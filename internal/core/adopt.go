package core

import (
	"context"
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
	ExePath                  string            `json:"exe_path"`
	ControllerListen         string            `json:"controller_listen"`
	LoadedGeoDataDigests     map[string]string `json:"loaded_geodata_digests"`
	LoadedRuleSetDigests     map[string]string `json:"loaded_ruleset_digests,omitempty"`
	LoadedTailscaleOutbounds map[string]string `json:"loaded_tailscale_outbounds,omitempty"`
	StartedAt                time.Time         `json:"started_at"`
}

// MihomoNativeTailscaleDigests fingerprints each native outbound's definition
// and credential. It returns nil when the manifest has no native outbounds.
func MihomoNativeTailscaleDigests(outbounds []store.SnapshotTailscaleOutbound) map[string]string {
	var digests map[string]string
	for _, ob := range outbounds {
		if ob.Kind != "mihomo-native" {
			continue
		}
		if digests == nil {
			digests = make(map[string]string)
		}
		digests[ob.Name] = ob.ConfigSHA256 + ":" + ob.AuthKeySHA256
	}
	return digests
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
	if record.BootID == "" || record.PID <= 0 || record.Starttime == 0 || record.ExeIno == 0 ||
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

// OpenManagedPidfd distinguishes stale records from a live launcher that
// has not reached its recorded executable. The latter must never be signaled.
func OpenManagedPidfd(ctx context.Context, record CoreRuntimeState) (int, error) {
	fd, err := platform.OpenProcessPidfd(record.ProcessIdentity)
	if err != nil {
		return -1, err
	}
	ctx, cancel := context.WithTimeout(ctx, identityWindow)
	defer cancel()
	if err := waitExecutable(ctx, fd, record.ProcessIdentity); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func waitExecutable(ctx context.Context, fd int, id platform.ProcessIdentity) error {
	for {
		exited, err := platform.PidfdExited(fd)
		if err != nil {
			return err
		}
		if exited {
			return unix.ESRCH
		}
		dev, ino, err := platform.ProcessExeIdentity(id.PID)
		if err == nil && dev == id.ExeDev && ino == id.ExeIno {
			// Recheck the complete identity after observing the exec.
			verified, err := platform.OpenVerifiedPidfd(id)
			if err != nil {
				return err
			}
			return unix.Close(verified)
		}
		if !waitInterval(ctx, 5*time.Millisecond) {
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
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := send(fd, unix.SIGTERM); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	grace, cancel := context.WithTimeout(ctx, 2*time.Second)
	err := platform.PollPidfd(grace, fd)
	cancel()
	if err == nil || ctx.Err() != nil || !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if err := send(fd, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	forced, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return platform.PollPidfd(forced, fd)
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
