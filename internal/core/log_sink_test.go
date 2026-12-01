package core

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func TestUnitLogSinkDrainMarker(t *testing.T) {
	state, err := store.OpenRoot(filepath.Join(t.TempDir(), "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	assertDrain := func(ctx context.Context, want bool, wantErr error) {
		t.Helper()
		drained, err := WaitLogSinkDrained(ctx, state)
		if drained != want || !errors.Is(err, wantErr) {
			t.Fatalf("drained=%t error=%v, want %t %v", drained, err, want, wantErr)
		}
	}
	assertDrain(context.Background(), true, nil)
	logs, err := state.MkdirAll(logDir)
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	assertDrain(context.Background(), true, nil)
	marker := logMarker{RunID: "1234567890abcdef", Status: "running"}
	if err := logs.WriteJSONAtomic(logSinkState, marker); err != nil {
		t.Fatal(err)
	}
	assertDrain(context.Background(), false, nil)
	assertDrain(context.Background(), false, nil)
	var saved logMarker
	if err := logs.ReadJSON(logSinkState, &saved); err != nil || saved.Status != "aborted" || saved.RunID != marker.RunID {
		t.Fatalf("aborted marker %+v, error %v", saved, err)
	}
	marker.Status = "drained"
	if err := logs.WriteJSONAtomic(logSinkState, marker); err != nil {
		t.Fatal(err)
	}
	assertDrain(context.Background(), true, nil)

	lock, err := logs.OpenFile(logSinkLock, os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	assertDrain(ctx, false, ErrLogSinkDrainTimeout)
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	for _, original := range []string{
		`{`,
		`{"status":"drained"}`,
		`{"sink_run_id":"a","status":"drained"}`,
		`{"sink_run_id":"1234567890ABCDEF","status":"drained"}`,
		`{"sink_run_id":"1234567890abcdeg","status":"running"}`,
		`{"sink_run_id":"1234567890abcdef","status":"unknown"}`,
		"{ \"sink_run_id\": \"1234567890abcdef\", \"status\": \"aborted\" }\n",
	} {
		if err := logs.WriteFileAtomic(logSinkState, []byte(original), store.PrivateFileMode); err != nil {
			t.Fatal(err)
		}
		assertDrain(context.Background(), false, nil)
		preserved, err := logs.ReadFile(logSinkState)
		if err != nil || string(preserved) != original {
			t.Fatalf("unflushed marker was changed: %q %v", preserved, err)
		}
	}
	if err := logs.RemoveFile(logSinkState); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(logSinkState, filepath.Join(filepath.Dir(lock.Name()), logSinkState)); err != nil {
		t.Fatal(err)
	}
	assertDrain(context.Background(), false, ErrLogSinkStateRead)
	_, err = WaitLogSinkDrained(context.Background(), state)
	if !errors.Is(err, unix.ELOOP) {
		t.Fatalf("expected the underlying file open error, got %v", err)
	}
}

func TestUnitOversizedLogRecordsPreservePEMState(t *testing.T) {
	const chunkSize = 64
	begin := "-----BEGIN " + "PRIVATE KEY-----"
	end := "-----END " + "PRIVATE KEY-----"
	// Split the opening delimiter, then span another chunk with the label.
	longBegin := "-----BEGIN " + strings.Repeat("A", 2*chunkSize) + " " + "PRIVATE KEY-----"
	oversized := "<redacted oversized log line>\n"
	input := strings.Repeat("x", chunkSize-2) + longBegin + "\n" +
		"first key body\n" +
		strings.Repeat("x", chunkSize-4) + end + " and " + begin + "\n" +
		"second key body\n" +
		strings.Repeat("x", chunkSize-19) + end + "\n" +
		"public log line\n"
	reader := bufio.NewReaderSize(strings.NewReader(input), chunkSize)
	inPrivateKey := false
	for _, want := range []string{oversized, "<redacted>\n", oversized, "<redacted>\n", oversized, "public log line\n"} {
		line, err := redactedLogLine(reader, func() []string { return nil }, &inPrivateKey)
		if err != nil || line != want {
			t.Fatalf("redacted log line %q, %v, want %q", line, err, want)
		}
	}
	if inPrivateKey {
		t.Fatal("final oversized closing marker did not clear PEM state")
	}
}

func TestUnitLogSinkRedactionAndRotationTarget(t *testing.T) {
	const opaque = "opaque fixture credential"
	start := "-----BEGIN " + "OPENSSH " + "PRIVATE KEY-----"
	end := "-----END " + "OPENSSH " + "PRIVATE KEY-----"
	log := "value " + opaque + "\n" + start + "\nkey body\n" + end + "\n" + strings.Repeat("x", 150) + "\nfinal\n"
	reader := bufio.NewReaderSize(strings.NewReader(log), 64)
	inKey := false
	for _, want := range []string{
		"value <redacted>\n", "<redacted>\n", "<redacted>\n", "<redacted>\n",
		"<redacted oversized log line>\n", "final\n",
	} {
		got, err := redactedLogLine(reader, func() []string { return []string{opaque} }, &inKey)
		if got != want || err != nil {
			t.Fatalf("log line %q error %v, want %q", got, err, want)
		}
	}
	root := filepath.Join(t.TempDir(), "state")
	state, err := store.OpenRoot(root, true)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	logs, err := state.MkdirAll(logDir)
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, logDir, logBackup)); err != nil {
		t.Fatal(err)
	}
	if err := CheckLaunchPaths(state); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("rotation target symlink was accepted: %v", err)
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "unchanged" {
		t.Fatalf("rotation target was modified: %q %v", data, err)
	}
}

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "_log-sink" {
		store.InitProcessUmask()
		if err := RunLogSink(os.Args[2:]); err != nil {
			_, _ = os.Stderr.WriteString(err.Error())
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestUnitLogSinkDetachedRotation(t *testing.T) {
	state, err := store.OpenRoot(filepath.Join(t.TempDir(), "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	logs, err := state.MkdirAll(logDir)
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	if err := logs.WriteFileAtomic(logFile, make([]byte, maxLogSize), store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	opaque := "synthetic opaque value"
	writer, err := startLogSink(ctx, state, "0123456789abcdef", "fedcba9876543210", []string{opaque})
	if err != nil {
		t.Fatal(err)
	}
	_, err = writer.WriteString("stderr included " + opaque + "\n")
	if closeErr := writer.Close(); err != nil || closeErr != nil {
		t.Fatal(errors.Join(err, closeErr))
	}
	drained, err := WaitLogSinkDrained(ctx, state)
	if err != nil || !drained {
		t.Fatalf("sink did not drain: %v %v", drained, err)
	}
	active, err := logs.ReadFile(logFile)
	if err != nil || string(active) != "stderr included <redacted>\n" {
		t.Fatalf("active redacted log %q: %v", active, err)
	}
	for _, name := range []string{logFile, logBackup} {
		file, err := logs.OpenFile(name, os.O_RDONLY)
		if err != nil {
			t.Fatal(err)
		}
		info, err := file.Stat()
		file.Close()
		if err != nil || info.Size() > maxLogSize || info.Mode().Perm() != store.PrivateFileMode {
			t.Fatalf("rotated log %s info=%v err=%v", name, info, err)
		}
	}
}

func TestUnitLogSinkRedactionRejectsForgedMarkerWithoutSignaling(t *testing.T) {
	state, err := store.OpenRoot(filepath.Join(t.TempDir(), "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	logs, err := state.MkdirAll(logDir)
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	bootID, err := platform.BootID()
	if err != nil {
		t.Fatal(err)
	}

	// Start a bystander process that terminates on unhandled SIGUSR1.
	bystander := exec.Command("/bin/sleep", "10")
	if err := bystander.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = bystander.Process.Kill()
		_ = bystander.Wait()
	})
	bStart, err := platform.ProcessStarttime(bystander.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	bDev, bIno, err := platform.ProcessExeIdentity(bystander.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}

	// Start a second process acting as a mock managed core with its own pipe.
	coreR, coreW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer coreR.Close()
	mockCore := exec.Command("/bin/sleep", "10")
	mockCore.Stdout, mockCore.Stderr = coreW, coreW
	if err := mockCore.Start(); err != nil {
		coreW.Close()
		t.Fatal(err)
	}
	coreW.Close()
	t.Cleanup(func() {
		_ = mockCore.Process.Kill()
		_ = mockCore.Wait()
	})
	cStart, err := platform.ProcessStarttime(mockCore.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	cDev, cIno, err := platform.ProcessExeIdentity(mockCore.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	coreRuntime := &CoreRuntimeState{
		ProcessIdentity: platform.ProcessIdentity{
			CoreIdentity: route.CoreIdentity{BootID: bootID, PID: mockCore.Process.Pid, Starttime: cStart},
			UID:          os.Geteuid(), ExeDev: cDev, ExeIno: cIno,
		},
		ControllerListen: "127.0.0.1:19090",
	}

	// Case 1: forged marker pointing to an unrelated live binary under the same UID.
	forged := logMarker{
		ProcessIdentity: platform.ProcessIdentity{
			CoreIdentity: route.CoreIdentity{BootID: bootID, PID: bystander.Process.Pid, Starttime: bStart},
			UID:          os.Geteuid(), ExeDev: bDev, ExeIno: bIno,
		},
		RunID: "1234567890abcdef", Status: "running", RedactedSnapshots: []string{"fedcba9876543210"},
	}
	if err := logs.WriteJSONAtomic(logSinkState, forged); err != nil {
		t.Fatal(err)
	}
	if err := UpdateLogRedactions(context.Background(), state, coreRuntime, "0000000000000001"); err == nil {
		t.Fatal("forged marker pointing to unrelated binary was accepted")
	}
	bFD, err := platform.PidfdOpen(bystander.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(bFD)
	if exited, err := platform.PidfdExited(bFD); err != nil || exited {
		t.Fatalf("unrelated process exited=%t err=%v after rejected redaction update", exited, err)
	}

	// Case 2: real _log-sink binary (matching exe) connected to a different pipe.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	unrelatedSinkWriter, err := startLogSink(ctx, state, "1234567890abcdef", "fedcba9876543210", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = unrelatedSinkWriter.Close()
		_, _ = WaitLogSinkDrained(context.Background(), state)
	}()
	if err := UpdateLogRedactions(ctx, state, coreRuntime, "0000000000000001"); err == nil {
		t.Fatal("unattached log sink was accepted for redaction refresh")
	}
}
