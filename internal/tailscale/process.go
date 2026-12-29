package tailscale

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const (
	gateLogDirName      = "logs"
	gateLogFileName     = "tailscale-gate.log"
	gateLogBackupName   = "tailscale-gate.log.1"
	maxGateLogBytes     = 5 << 20
	socketReadyTimeout  = 8 * time.Second
	gracefulStopTimeout = 5 * time.Second
)

func GateStateDir(paths store.Paths) string {
	return filepath.Join(paths.StateDir, "tailscale", "gate")
}

func GateSocketPath(paths store.Paths) string {
	return filepath.Join(paths.RuntimeDir, "tailscale-gate.sock")
}

func toPlatformIdentity(id store.GateProcessIdentity) platform.ProcessIdentity {
	return platform.ProcessIdentity{
		CoreIdentity: route.CoreIdentity{
			BootID:    id.BootID,
			PID:       id.PID,
			Starttime: id.Starttime,
		},
		UID:    id.UID,
		ExeDev: id.ExeDev,
		ExeIno: id.ExeIno,
	}
}

func openManagedProcessPidfd(id store.GateProcessIdentity) (int, error) {
	if err := id.Validate(); err != nil {
		return -1, err
	}
	return platform.OpenVerifiedPidfd(toPlatformIdentity(id))
}

// IsVerifiedProcessAlive checks via pidfd + executable/starttime/boot_id/uid
// whether the recorded managed tailscaled process is still alive.
func IsVerifiedProcessAlive(id *store.GateProcessIdentity) bool {
	if id == nil {
		return false
	}
	fd, err := openManagedProcessPidfd(*id)
	if err != nil {
		return false
	}
	exited, pollErr := platform.PidfdExited(fd)
	_ = unix.Close(fd)
	return pollErr == nil && !exited
}

// StopVerifiedProcess stops a managed tailscaled process strictly after
// verifying its ProcessIdentity via OpenVerifiedPidfd (never signaling a
// recycled PID), then removes its private Unix socket.
func StopVerifiedProcess(ctx context.Context, id *store.GateProcessIdentity, sockPath string) error {
	var stopErr error
	if id != nil {
		pidfd, err := openManagedProcessPidfd(*id)
		if err == nil {
			defer unix.Close(pidfd)
			if sigErr := platform.PidfdSendSignal(pidfd, unix.SIGTERM); sigErr != nil && !errors.Is(sigErr, unix.ESRCH) {
				stopErr = sigErr
			} else {
				grace := gracefulStopTimeout
				if deadline, ok := ctx.Deadline(); ok {
					grace = min(grace, time.Until(deadline)/2)
				}
				waitCtx, cancel := context.WithTimeout(ctx, grace)
				pollErr := platform.PollPidfd(waitCtx, pidfd)
				cancel()
				if pollErr != nil {
					if err := platform.PidfdSendSignal(pidfd, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
						stopErr = err
					} else {
						killCtx, killCancel := context.WithTimeout(ctx, 2*time.Second)
						stopErr = platform.PollPidfd(killCtx, pidfd)
						killCancel()
					}
				}
			}
		} else if !errors.Is(err, unix.ESRCH) && !errors.Is(err, platform.ErrProcessIdentity) {
			stopErr = err
		}
	}
	if stopErr == nil {
		stopErr = removeManagedSocket(sockPath)
	}
	return stopErr
}

func removeManagedSocket(sockPath string) error {
	if sockPath == "" || strings.HasPrefix(sockPath, "/var/run/tailscale") {
		return nil
	}
	if err := unix.Unlink(sockPath); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove managed Tailscale socket: %w", err)
	}
	return nil
}

type managedUserspaceProc struct {
	cmd         *exec.Cmd
	identity    store.GateProcessIdentity
	socksListen string
	logDone     chan struct{}
	log         *managedLogWriter
}

func (p *managedUserspaceProc) Identity() store.GateProcessIdentity {
	return p.identity
}

// StartUserspaceTailscaled launches official unmodified tailscaled in non-root
// userspace networking mode with isolated 0700 state dir, private Unix socket,
// strict proxy-isolated env, and a bounded redacted log sink.
func StartUserspaceTailscaled(ctx context.Context, paths store.Paths, stateRoot *store.Root, cfg store.TailscaleConfig, controlProxyURL string, secrets []string, reservedPorts ...uint16) (*managedUserspaceProc, error) {
	if cfg.Userspace.AuthKeyFile != "" {
		key, err := store.ReadTailscaleAuthKeyFile(cfg.Userspace.AuthKeyFile)
		if err != nil {
			return nil, store.ControlError("validation_failed", err.Error(), nil)
		}
		secrets = append(append([]string(nil), secrets...), key)
	}
	bin := cfg.Userspace.EffectiveTailscaledBinary()
	resolved, _, err := binselect.Resolve(paths, "tailscaled", bin)
	if err != nil {
		return nil, store.ControlError("tailscale_binary_missing",
			"official tailscaled executable unavailable", nil)
	}

	// Ensure private 0700 state, log, and runtime directories.
	gateDirRoot, err := stateRoot.MkdirAll(filepath.Join("tailscale", "gate"))
	if err != nil {
		return nil, fmt.Errorf("prepare userspace tailscale state dir: %w", err)
	}
	gateDirPath := gateDirRoot.Path()
	_ = gateDirRoot.Close()

	runtimeRoot, err := paths.OpenRuntime(true)
	if err != nil {
		return nil, fmt.Errorf("prepare runtime dir for tailscale socket: %w", err)
	}
	sockPath := filepath.Join(runtimeRoot.Path(), "tailscale-gate.sock")
	_ = runtimeRoot.Close()

	args := []string{
		"--tun=userspace-networking",
		"--statedir=" + gateDirPath,
		"--socket=" + sockPath,
	}
	if cfg.Userspace.EffectiveIdentityMode() == "ephemeral" {
		args = append(args, "--state=mem:")
	}
	if cfg.Userspace.Network.UDPPort > 0 {
		args = append(args, "--port="+strconv.Itoa(int(cfg.Userspace.Network.UDPPort)))
	}
	var socksListen string
	if cfg.Userspace.Outbound.Enabled {
		// Select a private port distinct from the configured guard port.
		publicAddr, err := net.ResolveTCPAddr("tcp", cfg.ReservedOutboundListen())
		if err != nil {
			return nil, err
		}
		for {
			probe, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			socksListen = probe.Addr().String()
			port := probe.Addr().(*net.TCPAddr).Port
			_ = probe.Close()
			if port != publicAddr.Port && !slices.Contains(reservedPorts, uint16(port)) {
				break
			}
		}
		args = append(args, "--socks5-server="+socksListen)
	}
	if cfg.Userspace.Network.EffectiveNoLogsNoSupport() {
		args = append(args, "--no-logs-no-support")
	}

	logDir, err := stateRoot.MkdirAll(gateLogDirName)
	if err != nil {
		return nil, fmt.Errorf("prepare tailscale gate log dir: %w", err)
	}
	if err := checkExistingGateLogs(logDir); err != nil {
		_ = logDir.Close()
		return nil, fmt.Errorf("prepare tailscale gate logs: %w", err)
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		_ = logDir.Close()
		return nil, err
	}

	cmd := exec.Command(resolved, args...)
	cmd.Env = BuildTailscaleChildEnv(gateDirPath, controlProxyURL)
	cmd.Stdout = pw
	cmd.Stderr = pw
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	// Remove any stale private socket left behind by an exited process.
	if err := removeManagedSocket(sockPath); err != nil {
		return nil, errors.Join(err, pr.Close(), pw.Close(), logDir.Close())
	}
	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		_ = logDir.Close()
		return nil, fmt.Errorf("start tailscaled: %s", store.Redact(err.Error(), secrets...))
	}
	_ = pw.Close()

	logDone := make(chan struct{})
	log := &managedLogWriter{dir: logDir}
	log.AddSecrets(secrets...)
	go pumpRedactedLog(pr, log, logDone)

	// Reap child in background so PidfdExited transitions cleanly when stopped.
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	pid := cmd.Process.Pid

	// Wait for private Unix socket readiness or early exit before pinning
	// exe identity so script/wrapper binaries have finished execve.
	readyCtx, cancel := context.WithTimeout(ctx, socketReadyTimeout)
	defer cancel()
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()
	for {
		conn, dialErr := net.DialTimeout("unix", sockPath, 100*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			bootID, err := platform.BootID()
			if err != nil {
				_ = cmd.Process.Kill()
				return nil, err
			}
			startTime, err := platform.ProcessStarttime(pid)
			if err != nil {
				_ = cmd.Process.Kill()
				return nil, err
			}
			exeDev, exeIno, err := platform.ProcessExeIdentity(pid)
			if err != nil {
				_ = cmd.Process.Kill()
				return nil, err
			}
			id := store.GateProcessIdentity{
				BootID:    bootID,
				PID:       pid,
				Starttime: startTime,
				UID:       os.Geteuid(),
				ExeDev:    exeDev,
				ExeIno:    exeIno,
			}
			return &managedUserspaceProc{cmd: cmd, identity: id, socksListen: socksListen, logDone: logDone, log: log}, nil
		}
		select {
		case exitErr := <-waitDone:
			_ = os.Remove(sockPath)
			return nil, fmt.Errorf("tailscaled exited before socket became ready: %v", exitErr)
		case <-readyCtx.Done():
			_ = cmd.Process.Kill()
			_ = os.Remove(sockPath)
			return nil, fmt.Errorf("timed out waiting for userspace tailscaled socket %s: %w", sockPath, readyCtx.Err())
		case <-ticker.C:
		}
	}
}

var gateLogMu sync.Mutex

func openGateLog(dir *store.Root, name string, flags int) (*os.File, unix.Stat_t, error) {
	const disallowedModeBits = 0o7777 &^ uint32(store.PrivateFileMode)
	var mode uint32
	if flags&unix.O_CREAT != 0 {
		mode = uint32(store.PrivateFileMode)
	}
	// Open relative to the pinned directory. Nonblocking opens let us reject
	// special files without waiting for a FIFO peer.
	fd, err := unix.Openat(dir.FD(), name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, mode)
	if err != nil {
		return nil, unix.Stat_t{}, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, unix.Stat_t{}, &fs.PathError{Op: "stat", Path: name, Err: err}
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Mode&disallowedModeBits != 0 {
		_ = unix.Close(fd)
		return nil, unix.Stat_t{}, fmt.Errorf("%w: %s must be a regular file owned by the current user with mode 0600 or stricter and a single link", store.ErrValidation, name)
	}
	return os.NewFile(uintptr(fd), filepath.Join(dir.Path(), name)), st, nil
}

func checkExistingGateLog(dir *store.Root, name string, flags int) error {
	file, _, err := openGateLog(dir, name, flags)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return file.Close()
}

func checkExistingGateLogs(dir *store.Root) error {
	gateLogMu.Lock()
	defer gateLogMu.Unlock()
	if err := checkExistingGateLog(dir, gateLogFileName, unix.O_WRONLY|unix.O_APPEND); err != nil {
		return err
	}
	return checkExistingGateLog(dir, gateLogBackupName, unix.O_RDONLY)
}

func appendGateLog(dir *store.Root, line string) error {
	gateLogMu.Lock()
	defer gateLogMu.Unlock()
	const flags = unix.O_CREAT | unix.O_APPEND | unix.O_WRONLY
	f, st, err := openGateLog(dir, gateLogFileName, flags)
	if err != nil {
		return err
	}
	if st.Size+int64(len(line)) > maxGateLogBytes {
		_ = f.Close()
		if err := checkExistingGateLog(dir, gateLogBackupName, unix.O_RDONLY); err != nil {
			return err
		}
		if err := dir.Rename(gateLogFileName, gateLogBackupName); err != nil {
			return err
		}
		f, _, err = openGateLog(dir, gateLogFileName, flags)
		if err != nil {
			return err
		}
	}
	defer f.Close()
	_, err = f.WriteString(line)
	return err
}

type managedLogWriter struct {
	mu      sync.Mutex
	dir     *store.Root
	secrets []string
}

func (w *managedLogWriter) AddSecrets(secrets ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, secret := range secrets {
		if secret != "" && !slices.Contains(w.secrets, secret) {
			w.secrets = append(w.secrets, secret)
		}
	}
}

func (w *managedLogWriter) Write(line []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := appendGateLog(w.dir, store.Redact(string(line), w.secrets...)+"\n"); err != nil {
		return 0, err
	}
	return len(line), nil
}

func pumpRedactedLog(r io.ReadCloser, log *managedLogWriter, done chan struct{}) {
	defer close(done)
	defer r.Close()
	defer log.dir.Close()

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		// Keep draining the child's pipe if its log is no longer safe to write.
		_, _ = log.Write(scanner.Bytes())
	}
}

// ReadRedactedLogs returns the last N (1..1000) redacted lines of tailscale-gate.log.
func ReadRedactedLogs(stateRoot *store.Root, lines int, extraSecrets ...string) ([]string, error) {
	if lines <= 0 {
		lines = 100
	}
	if lines > 1000 {
		lines = 1000
	}
	if stateRoot == nil {
		return []string{}, nil
	}
	logDir, err := stateRoot.OpenDir(gateLogDirName)
	if errors.Is(err, fs.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer logDir.Close()
	file, _, err := openGateLog(logDir, gateLogFileName, unix.O_RDONLY)
	if errors.Is(err, fs.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		return nil, err
	}
	rawLines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(rawLines) == 1 && rawLines[0] == "" {
		return []string{}, nil
	}
	if len(rawLines) > lines {
		rawLines = rawLines[len(rawLines)-lines:]
	}
	out := make([]string, len(rawLines))
	for i, l := range rawLines {
		out[i] = store.Redact(l, extraSecrets...)
	}
	return out, nil
}
