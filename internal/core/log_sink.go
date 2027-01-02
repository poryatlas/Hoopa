package core

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const (
	logDir           = "logs"
	logFile          = "mihomo.log"
	logBackup        = "mihomo.log.1"
	logSinkLock      = ".log-sink.lock"
	logSinkState     = ".log-sink-state.json"
	logSinkReload    = ".log-sink-reload.json"
	maxLogSize       = 10 << 20
	logWait          = 5 * time.Second
	logRedactionWait = time.Second
)

var (
	ErrLogSinkReadyTimeout = errors.New("Mihomo log sink readiness timed out")
	ErrLogSinkDrainTimeout = errors.New("Mihomo log sink drain timed out")
	ErrLogSinkStateRead    = errors.New("could not read Mihomo log sink state")
)

type logMarker struct {
	platform.ProcessIdentity
	RunID             string   `json:"sink_run_id"`
	Status            string   `json:"status"`
	RedactedSnapshots []string `json:"redacted_snapshots"`
	RedactionAck      string   `json:"redaction_ack"`
}

// Mask the embedded identity decoder so the surrounding record's fields
// are also decoded, retaining the missing-UID sentinel for legacy data.
func (r *logMarker) UnmarshalJSON(data []byte) error {
	type record logMarker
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
	*r = logMarker(v)
	return nil
}

type logReloadRequest struct {
	SnapshotID string `json:"snapshot_id"`
}

// WaitLogSinkDrained distinguishes a clean flush from a sink that exited
// prematurely. Only errors leave the drain state unverified.
func WaitLogSinkDrained(ctx context.Context, state *store.Root) (bool, error) {
	dir, err := state.OpenDir(logDir)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	defer dir.Close()
	lock, err := dir.OpenFile(logSinkLock, os.O_RDONLY)
	if errors.Is(err, fs.ErrNotExist) {
		marker, markerErr := dir.OpenFile(logSinkState, os.O_RDONLY)
		if errors.Is(markerErr, fs.ErrNotExist) {
			return true, nil
		}
		if markerErr != nil {
			return false, fmt.Errorf("%w: %w", ErrLogSinkStateRead, markerErr)
		}
		marker.Close()
		lock, err = dir.OpenFile(logSinkLock, os.O_CREATE|os.O_RDWR)
	}
	if err != nil {
		return false, err
	}
	defer lock.Close()
	ctx, cancel := context.WithTimeout(ctx, logWait)
	defer cancel()
	for {
		err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		switch {
		case err == nil:
			return readLogDrainMarker(dir)
		case !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR):
			return false, err
		case !waitInterval(ctx, 15*time.Millisecond):
			return false, ErrLogSinkDrainTimeout
		}
	}
}

func readLogDrainMarker(dir *store.Root) (bool, error) {
	data, err := dir.ReadFile(logSinkState)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrLogSinkStateRead, err)
	}
	var marker logMarker
	if json.Unmarshal(data, &marker) != nil || !isSinkRunID(marker.RunID) {
		return false, nil
	}
	switch marker.Status {
	case "drained":
		return true, nil
	case "running":
		marker.Status = "aborted"
		return false, dir.WriteJSONAtomic(logSinkState, marker)
	default:
		return false, nil
	}
}

func isSinkRunID(id string) bool {
	if len(id) != 16 {
		return false
	}
	for _, b := range []byte(id) {
		if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return false
		}
	}
	return true
}

// UpdateLogRedactions confirms the running sink has loaded this staged
// snapshot before its config can be sent to Mihomo on the same PID.
func UpdateLogRedactions(ctx context.Context, state *store.Root, runtime *CoreRuntimeState, snapshotID string) error {
	ctx, cancel := context.WithTimeout(ctx, logRedactionWait)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if runtime == nil {
		return errors.New("managed Mihomo runtime identity is required for log redaction update")
	}
	dir, err := state.OpenDir(logDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	marker := logMarker{ProcessIdentity: platform.ProcessIdentity{UID: -1}}
	if err := dir.ReadJSON(logSinkState, &marker); err != nil {
		return err
	}
	if !isSinkRunID(marker.RunID) || marker.Status != "running" {
		return errors.New("Mihomo log sink is not running")
	}
	selfDev, selfIno, err := platform.ProcessExeIdentity(os.Getpid())
	if err != nil {
		return err
	}
	if marker.UID != os.Geteuid() || marker.PID == os.Getpid() || marker.PID == runtime.PID ||
		marker.ExeDev != selfDev || marker.ExeIno != selfIno {
		return errors.New("Mihomo log sink executable identity could not be verified")
	}
	coreFD, err := platform.OpenProcessHandle(runtime.ProcessIdentity)
	if err != nil {
		return err
	}
	defer coreFD.Close()
	handle, err := platform.OpenProcessHandle(marker.ProcessIdentity)
	if err != nil {
		return err
	}
	defer handle.Close()
	if err := verifyLogSinkPipe(handle, marker.PID, coreFD, runtime.PID); err != nil {
		return err
	}
	if err := dir.WriteJSONAtomic(logSinkReload, logReloadRequest{SnapshotID: snapshotID}); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := handle.Signal(unix.SIGUSR1); err != nil {
		return err
	}
	for ctx.Err() == nil {
		current := logMarker{ProcessIdentity: platform.ProcessIdentity{UID: -1}}
		if err := dir.ReadJSON(logSinkState, &current); err != nil {
			return err
		}
		if current.RunID != marker.RunID || current.ProcessIdentity != marker.ProcessIdentity || current.Status != "running" {
			return errors.New("Mihomo log sink changed during redaction update")
		}
		exited, err := handle.Exited()
		if err != nil {
			return err
		}
		if exited {
			return errors.New("Mihomo log sink exited during redaction update")
		}
		if current.RedactionAck == snapshotID && containsString(current.RedactedSnapshots, snapshotID) {
			return ctx.Err()
		}
		waitInterval(ctx, 10*time.Millisecond)
	}
	return ctx.Err()
}

func verifyLogSinkPipe(sinkFD *platform.ProcessHandle, sinkPID int, coreFD *platform.ProcessHandle, corePID int) error {
	sinkIn, err := procPipeIdentity(sinkPID, 0)
	if err != nil {
		return fmt.Errorf("verify Mihomo log sink stdin pipe: %w", err)
	}
	coreOut, err := procPipeIdentity(corePID, 1)
	if err != nil {
		return fmt.Errorf("verify Mihomo stdout pipe: %w", err)
	}
	coreErr, err := procPipeIdentity(corePID, 2)
	if err != nil {
		return fmt.Errorf("verify Mihomo stderr pipe: %w", err)
	}
	if sinkIn != coreOut || sinkIn != coreErr {
		return errors.New("Mihomo log sink is not attached to the managed core log pipe")
	}
	for _, fd := range []*platform.ProcessHandle{sinkFD, coreFD} {
		exited, err := fd.Exited()
		if err != nil {
			return err
		}
		if exited {
			return unix.ESRCH
		}
	}
	return nil
}

func startLogSink(ctx context.Context, state *store.Root, runID, snapshotID string, sensitive []string) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := state.MkdirAll(logDir)
	if err != nil {
		return nil, err
	}
	dir.Close()
	dirFD, err := state.OpenDirFD(logDir)
	if err != nil {
		return nil, err
	}
	defer dirFD.Close()
	stateDirFD, err := state.OpenDirFD(".")
	if err != nil {
		return nil, err
	}
	defer stateDirFD.Close()
	logR, logW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer logR.Close()
	readyR, readyW, err := os.Pipe()
	if err != nil {
		logW.Close()
		return nil, err
	}
	defer readyR.Close()
	defer readyW.Close()
	secretsR, secretsW, err := os.Pipe()
	if err != nil {
		logW.Close()
		return nil, err
	}
	defer secretsR.Close()
	defer secretsW.Close()

	cmd := exec.Command(selfExecutable, "_log-sink", runID, snapshotID)
	cmd.Env = BuildMihomoChildEnv("/")
	cmd.Stdin = logR
	cmd.ExtraFiles = []*os.File{dirFD, readyW, secretsR, stateDirFD}
	handle, done, err := startDetached(cmd)
	if err != nil {
		logW.Close()
		return nil, err
	}
	defer handle.Close()
	logR.Close()
	readyW.Close()
	secretsR.Close()

	ctx, cancel := context.WithTimeout(ctx, logWait)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = readyR.SetReadDeadline(deadline)
	_ = secretsW.SetWriteDeadline(deadline)
	stopCancel := context.AfterFunc(ctx, func() {
		readyR.SetReadDeadline(time.Now())
		secretsW.SetWriteDeadline(time.Now())
	})
	defer stopCancel()
	err = json.NewEncoder(secretsW).Encode(sensitive)
	secretsW.Close()
	if err == nil {
		var reply [1]byte
		_, err = io.ReadFull(readyR, reply[:])
		if err == nil && reply[0] == 1 && ctx.Err() == nil {
			return logW, nil
		}
		if err == nil {
			err = errors.New("log sink did not confirm readiness")
		}
	}

	logW.Close()
	if ctx.Err() != nil || errors.Is(err, os.ErrDeadlineExceeded) {
		_ = handle.Signal(unix.SIGKILL)
		select {
		case <-done:
		case <-time.After(100 * time.Millisecond):
			// The reaper still owns Wait if the child is blocked in I/O.
		}
		return nil, ErrLogSinkReadyTimeout
	}
	return nil, fmt.Errorf("Mihomo log sink failed before readiness: %w", err)
}

// RunLogSink is the detached entrypoint. It writes through the inherited
// logs directory FD and uses the state directory FD only for redaction reads.
func RunLogSink(args []string) error {
	if len(args) != 2 || !isSinkRunID(args[0]) || len(args[1]) != 16 {
		return errors.New("expected _log-sink with a run ID and snapshot ID")
	}
	dir, err := store.RootFromDirFD(os.NewFile(3, logDir))
	if err != nil {
		return err
	}
	defer dir.Close()
	ready := os.NewFile(4, "sink readiness")
	defer ready.Close()
	secrets := os.NewFile(5, "sink redactions")
	defer secrets.Close()
	state, err := store.RootFromDirFD(os.NewFile(6, "redaction source"))
	if err != nil {
		return err
	}
	defer state.Close()

	lock, err := dir.OpenFile(logSinkLock, os.O_CREATE|os.O_RDWR)
	if err != nil {
		return err
	}
	defer lock.Close()
	poll := []unix.PollFd{
		{Fd: int32(ready.Fd())},
		{Fd: int32(os.Stdin.Fd())},
	}
	for {
		if gone, err := sinkParentGone(poll, 0); gone || err != nil {
			return err
		}
		err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			return err
		}
		if gone, err := sinkParentGone(poll, 15); gone || err != nil {
			return err
		}
	}
	if gone, err := sinkParentGone(poll, 0); gone || err != nil {
		return err
	}

	var sensitive []string
	if err := json.NewDecoder(secrets).Decode(&sensitive); err != nil {
		return err
	}
	secrets.Close()
	if err := checkLogFiles(dir); err != nil {
		return err
	}
	file, err := openLog(dir)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	size := info.Size()
	bootID, err := platform.BootID()
	if err != nil {
		return err
	}
	pid := os.Getpid()
	starttime, err := platform.ProcessStarttime(pid)
	if err != nil {
		return err
	}
	exeDev, exeIno, err := platform.ProcessExeIdentity(pid)
	if err != nil {
		return err
	}
	marker := logMarker{
		ProcessIdentity: platform.NativeProcessIdentity(pid, os.Geteuid(), bootID, starttime, exeDev, exeIno),
		RunID:           args[0], Status: "running", RedactedSnapshots: []string{args[1]},
	}
	updates := make(chan os.Signal, 1)
	signal.Notify(updates, unix.SIGUSR1)
	defer signal.Stop(updates)
	if err := dir.WriteJSONAtomic(logSinkState, marker); err != nil {
		return err
	}
	var redactions atomic.Pointer[[]string]
	redactions.Store(&sensitive)
	updateCtx, stopUpdates := context.WithCancel(context.Background())
	updatesDone := make(chan struct{})
	go func() {
		defer close(updatesDone)
		for updateCtx.Err() == nil {
			select {
			case <-updateCtx.Done():
				return
			case <-updates:
				_ = extendLogRedactions(dir, state, &marker, &redactions)
			}
		}
	}()
	defer func() {
		stopUpdates()
		<-updatesDone
	}()
	// If the parent died after the final liveness check, the log writer also
	// closed. Drain to EOF even when the readiness notification fails.
	_, _ = ready.Write([]byte{1})
	ready.Close()

	reader := bufio.NewReaderSize(os.Stdin, 256<<10)
	currentRedactions := func() []string { return *redactions.Load() }
	inPrivateKey := false
	for {
		line, err := redactedLogLine(reader, currentRedactions, &inPrivateKey)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		if size+int64(len(line)) > maxLogSize {
			if err := file.Sync(); err != nil {
				return err
			}
			if err := file.Close(); err != nil {
				return err
			}
			if err := dir.Rename(logFile, logBackup); err != nil {
				return err
			}
			next, err := openLog(dir)
			if err != nil {
				return err
			}
			file, size = next, 0
		}
		written, err := file.WriteString(line)
		if err != nil {
			return err
		}
		size += int64(written)
	}
	if err := file.Sync(); err != nil {
		return err
	}
	stopUpdates()
	<-updatesDone
	marker.Status = "drained"
	return dir.WriteJSONAtomic(logSinkState, marker)
}

func extendLogRedactions(dir, state *store.Root, marker *logMarker, redactions *atomic.Pointer[[]string]) error {
	var request logReloadRequest
	if err := dir.ReadJSON(logSinkReload, &request); err != nil {
		return err
	}
	id := request.SnapshotID
	config, err := store.ReadSnapshotConfig(state, id)
	if err != nil {
		return err
	}
	secret, err := store.ReadCoreSecret(state)
	if err != nil {
		return err
	}
	values, err := logSensitiveValues(config, secret)
	if err != nil {
		return err
	}
	values = append(values, (*redactions.Load())...)
	sort.Strings(values)
	if len(values) >= 2 {
		k := 1
		for i := 1; i < len(values); i++ {
			if values[i] != values[i-1] {
				values[k] = values[i]
				k++
			}
		}
		clear(values[k:])
		values = values[:k]
	}
	redactions.Store(&values)
	if !containsString(marker.RedactedSnapshots, id) {
		marker.RedactedSnapshots = append(marker.RedactedSnapshots, id)
	}
	marker.RedactionAck = id
	return dir.WriteJSONAtomic(logSinkState, marker)
}

func sinkParentGone(fds []unix.PollFd, timeoutMS int) (bool, error) {
	for {
		_, err := unix.Poll(fds, timeoutMS)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		for _, fd := range fds {
			if fd.Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
				return true, err
			}
		}
		return false, err
	}
}

func checkLogFiles(dir *store.Root) error {
	for _, name := range []string{logFile, logBackup, logSinkLock, logSinkState} {
		file, err := dir.OpenFile(name, os.O_RDONLY)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		info, err := file.Stat()
		file.Close()
		if err != nil {
			return err
		}
		if err := checkLogFile(info); err != nil {
			return err
		}
		if (name == logFile || name == logBackup) && info.Size() > maxLogSize {
			return errors.New("existing Mihomo log exceeds its size limit")
		}
	}
	return nil
}

func checkLogFile(info fs.FileInfo) error {
	stat := info.Sys().(*syscall.Stat_t)
	if stat.Nlink != 1 || stat.Uid != uint32(os.Geteuid()) || uint32(stat.Mode) != syscall.S_IFREG|uint32(store.PrivateFileMode) {
		return validationFailed("managed log files must be private, singly linked, and owned by the current user")
	}
	return nil
}

func openLog(dir *store.Root) (*os.File, error) {
	file, err := dir.OpenFile(logFile, os.O_APPEND|os.O_WRONLY|os.O_CREATE)
	if err == nil {
		if err = dir.Sync(); err != nil {
			file.Close()
		}
	}
	return file, err
}

func redactedLogLine(reader *bufio.Reader, sensitive func() []string, inPrivateKey *bool) (string, error) {
	line, err := reader.ReadSlice('\n')
	var markers pemMarkerScanner
	if errors.Is(err, bufio.ErrBufferFull) {
		// Discard the entire overlong line so fragments of credentials can
		// never reach disk. Keep scanning for markers across buffer boundaries.
		for {
			markers.scan(line, inPrivateKey)
			if !errors.Is(err, bufio.ErrBufferFull) {
				break
			}
			line, err = reader.ReadSlice('\n')
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		return "<redacted oversized log line>\n", nil
	}
	if err != nil && !(errors.Is(err, io.EOF) && len(line) > 0) {
		return "", err
	}
	wasPrivate := *inPrivateKey
	if bytes.Contains(line, []byte("-----")) {
		markers.scan(line, inPrivateKey)
	}
	if wasPrivate {
		return "<redacted>\n", nil
	}
	// A redaction update may have arrived while ReadSlice was blocked.
	raw := string(line)
	text := store.Redact(raw, sensitive()...)
	if strings.HasSuffix(raw, "\n") && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	if len(text) > maxLogSize {
		return "<redacted oversized log line>\n", nil
	}
	return text, nil
}

// pemMarkerScanner retains partial markers across chunks, including labels
// longer than a buffer, without retaining any discarded log bytes.
type pemMarkerScanner struct {
	dashes int
	prefix string
	label  bool
	suffix string
	begin  bool
}

func (s *pemMarkerScanner) scan(chunk []byte, inPrivateKey *bool) {
	for _, b := range chunk {
		if s.label {
			switch {
			case s.suffix != "" && b == s.suffix[0]:
				s.suffix = s.suffix[1:]
				if s.suffix == "" {
					*inPrivateKey = s.begin
					*s = pemMarkerScanner{}
					continue
				}
			case b == 'P':
				s.suffix = "RIVATE KEY-----"
			case b >= 'A' && b <= 'Z', b >= '0' && b <= '9', b == ' ':
				s.suffix = ""
			default:
				s.label = false
			}
		}
		switch {
		case b == '-':
			s.dashes = min(s.dashes+1, 5)
			s.prefix = ""
		case s.dashes == 5:
			s.dashes = 0
			switch b {
			case 'B':
				s.prefix, s.begin = "EGIN ", true
			case 'E':
				s.prefix, s.begin = "ND ", false
			}
		case s.prefix != "" && b == s.prefix[0]:
			s.prefix = s.prefix[1:]
			if s.prefix == "" {
				s.label, s.suffix = true, ""
			}
		default:
			s.prefix, s.dashes = "", 0
		}
	}
}
