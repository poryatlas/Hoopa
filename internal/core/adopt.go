package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const (
	RuntimeFile    = "core.json"
	identityWindow = 500 * time.Millisecond
	controllerWait = 5 * time.Second
)

var ErrIdentityUnverified = errors.New("Mihomo executable identity could not be verified")

type CoreRuntimeState struct {
	platform.ProcessIdentity
	ExePath              string            `json:"exe_path"`
	ControllerListen     string            `json:"controller_listen"`
	LoadedGeoDataDigests map[string]string `json:"loaded_geodata_digests"`
	LoadedRuleSetDigests map[string]string `json:"loaded_ruleset_digests,omitempty"`
	StartedAt            time.Time         `json:"started_at"`
}

// Mask the embedded identity decoder so the surrounding record's fields
// are also decoded, retaining the missing-UID sentinel for legacy data.
func (r *CoreRuntimeState) UnmarshalJSON(data []byte) error {
	type record CoreRuntimeState
	var v record
	v.UID = -1
	wire := struct {
		*record
		UnmarshalJSON struct{} `json:"-"`
	}{record: &v}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	v.Platform = store.ProcessPlatform(v.Platform)
	*r = CoreRuntimeState(v)
	return nil
}

func ReadRuntime(state *store.Root) (*CoreRuntimeState, error) {
	var record CoreRuntimeState
	record.UID = -1
	err := state.ReadJSON(RuntimeFile, &record)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !record.Valid() ||
		record.UID != os.Geteuid() {
		return nil, validationFailed("invalid managed Mihomo process record")
	}
	addr, err := store.ParseLoopbackAddrPort(record.ControllerListen)
	if err != nil {
		return nil, err
	}
	record.ControllerListen = addr.String()
	return &record, nil
}

// OpenManagedPidfd transfers descriptor ownership for legacy Linux callers.
func OpenManagedPidfd(ctx context.Context, record CoreRuntimeState) (int, error) {
	h, err := OpenManagedProcess(ctx, record)
	if err != nil {
		return -1, err
	}
	return h.TakeFD(), nil
}

// OpenManagedProcess distinguishes stale records from a live launcher that
// has not reached its recorded executable. The latter must never be signaled.
func OpenManagedProcess(ctx context.Context, record CoreRuntimeState) (*platform.ProcessHandle, error) {
	id := record.ProcessIdentity
	id.Platform = store.ProcessPlatform(id.Platform)
	if !id.Valid() {
		return nil, platform.ErrProcessIdentity
	}
	fd, err := platform.OpenProcessObserver(id)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, identityWindow)
	defer cancel()
	if err := waitExecutable(ctx, fd, id); err != nil {
		fd.Close()
		return nil, err
	}
	return fd, nil
}

func waitExecutable(ctx context.Context, fd *platform.ProcessHandle, id platform.ProcessIdentity) error {
	if fd == nil {
		return unix.EBADF
	}
	id.Platform = store.ProcessPlatform(id.Platform)
	if !id.Valid() {
		return platform.ErrProcessIdentity
	}
	for {
		exited, err := fd.Exited()
		if err != nil {
			return err
		}
		if exited {
			return unix.ESRCH
		}
		dev, ino, err := platform.ProcessExeIdentity(id.PID)
		if err == nil && dev == id.ExeDev && ino == id.ExeIno {
			// Recheck the complete identity after observing the exec.
			verified, err := platform.OpenProcessHandle(id)
			if err == nil {
				if err := verified.Close(); err != nil {
					return err
				}
				exited, err := fd.Exited()
				if err != nil {
					return err
				}
				if exited {
					return unix.ESRCH
				}
				return nil
			}
			// Keep waiting if the mapped executable flickered mid-exec; fail
			// immediately on exit or non-matching PID reuse.
			if !errors.Is(err, platform.ErrLiveProcessIdentityMismatch) {
				return err
			}
		}
		if !waitInterval(ctx, 5*time.Millisecond) {
			if exited, err := fd.Exited(); err != nil {
				return err
			} else if exited {
				return unix.ESRCH
			}
			return ErrIdentityUnverified
		}
	}
}

func IsStaleProcess(err error) bool {
	return errors.Is(err, unix.ESRCH) || errors.Is(err, platform.ErrProcessIdentity)
}

func (r CoreRuntimeState) NewClient(secret string, verify PeerVerifyFunc) (*Client, error) {
	return NewClient(r.ControllerListen, secret, r.ProcessIdentity, ClientOptions{
		VerifyPeer: verify, DisableKeepAlives: true,
	})
}

func WaitController(ctx context.Context, record CoreRuntimeState, secret string, verify PeerVerifyFunc) (string, error) {
	client, err := record.NewClient(secret, verify)
	if err != nil {
		return "", err
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, controllerWait)
	defer cancel()
	for {
		rpc, cancel := context.WithTimeout(ctx, time.Second)
		version, err := client.Version(rpc)
		cancel()
		if err == nil {
			return version, nil
		}
		if !waitInterval(ctx, 25*time.Millisecond) {
			return "", fmt.Errorf("Mihomo controller could not be verified: %w", err)
		}
	}
}

// StopVerified uses a verified pidfd from OpenManagedPidfd. The caller must
// durably reserve all affected routes before allowing either signal.
func StopVerified(ctx context.Context, fd int) error {
	return StopVerifiedWithSignal(ctx, fd, platform.PidfdSendSignal)
}

// StopVerifiedWithSignal uses send to dispatch the termination signals.
func StopVerifiedWithSignal(ctx context.Context, fd int, send func(int, unix.Signal) error) error {
	return stopProcess(ctx, func(sig unix.Signal) error { return send(fd, sig) }, func(ctx context.Context) error { return platform.PollPidfd(ctx, fd) })
}

func StopManaged(ctx context.Context, h *platform.ProcessHandle, send func(int, unix.Signal) error) error {
	if h == nil {
		return unix.EBADF
	}
	signal := h.Signal
	if send != nil {
		signal = func(sig unix.Signal) error { return send(h.FD(), sig) }
	}
	return stopProcess(ctx, signal, h.Wait)
}

// StopManagedChild terminates a direct child owned by startCore (notably on
// Darwin, where LaunchResult.Child retains the verified signaling handle and
// reapCoreChild closes it immediately before closing exited). Waiting on
// exited confirms the direct child has been reaped and avoids racing with
// reapCoreChild closing h.
func StopManagedChild(ctx context.Context, h *platform.ProcessHandle, exited <-chan struct{}, send func(int, unix.Signal) error) error {
	if exited == nil {
		return StopManaged(ctx, h, send)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-exited:
		return nil
	default:
	}
	if h == nil {
		return unix.EBADF
	}
	rawSignal := h.Signal
	if send != nil {
		rawSignal = func(sig unix.Signal) error { return send(h.FD(), sig) }
	}
	signal := func(sig unix.Signal) error {
		select {
		case <-exited:
			return unix.ESRCH
		default:
		}
		err := rawSignal(sig)
		if errors.Is(err, unix.EBADF) {
			// reapCoreChild closes h only after observing child exit and right
			// before cmd.Wait() closes exited. Let stopProcess confirm exit via
			// wait(grace/forced) instead of failing spuriously on the race.
			return nil
		}
		return err
	}
	wait := func(waitCtx context.Context) error {
		select {
		case <-exited:
			return nil
		case <-waitCtx.Done():
			select {
			case <-exited:
				return nil
			default:
				return waitCtx.Err()
			}
		}
	}
	return stopProcess(ctx, signal, wait)
}

func stopProcess(ctx context.Context, signal func(unix.Signal) error, wait func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := signal(unix.SIGTERM); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	grace, cancel := context.WithTimeout(ctx, 2*time.Second)
	err := wait(grace)
	cancel()
	if err == nil || ctx.Err() != nil || !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if err := signal(unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	forced, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return wait(forced)
}

func waitInterval(ctx context.Context, interval time.Duration) bool {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
