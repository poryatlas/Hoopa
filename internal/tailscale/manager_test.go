package tailscale

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

type recordingGateSink struct {
	events []GateEvent
	err    error
}

func (s *recordingGateSink) RecordGateEvent(ctx context.Context, ev GateEvent) {
	s.err = ctx.Err()
	s.events = append(s.events, ev)
}

func TestV4GateExtendAtomicAndEligible(t *testing.T) {
	paths, err := store.ResolvePaths(filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatal(err)
	}
	cfgRoot, err := store.OpenRoot(paths.ConfigDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer cfgRoot.Close()
	cfg := store.TailscaleConfig{Mode: "host", Gate: store.GatePolicyConfig{DefaultTTL: "5m", MaxTTL: "10m", ExpiringWarnBefore: "1m"}}
	if err := store.WriteTailscaleConfig(cfgRoot, cfg); err != nil {
		t.Fatal(err)
	}
	state, err := store.OpenRoot(paths.StateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	sink := &recordingGateSink{}
	m := NewManager(paths, state, nil, sink)
	now := time.Now().UTC().Truncate(time.Second)
	m.SetClock(func() time.Time { return now })
	base := store.GateLease{Target: "127.0.0.1:3000", TargetKind: "loopback", Proto: "tcp",
		Port: 3000, OpenedAt: now.Add(-time.Minute), ExpiresAt: now.Add(2 * time.Minute), WarnedExpiring: true}
	m.runtime = &store.GateRuntimeState{SchemaVersion: store.SchemaVersion, Mode: "host",
		SocketPath: store.DefaultGateHostSocket, Leases: map[string]store.GateLease{}}
	for i, name := range []string{"live", "expired", "pending", "failed"} {
		lease := base
		lease.Name, lease.Port = name, base.Port+uint16(i)
		switch name {
		case "expired":
			lease.ExpiresAt = now
		case "pending":
			lease.PendingOpen = true
		case "failed":
			lease.CleanupFailed = true
		}
		m.runtime.Leases[name] = lease
	}
	for _, name := range []string{"expired", "pending", "failed"} {
		_, err := m.Extend(t.Context(), name, false, "1m")
		assertErrorCode(t, err, "gate_not_found")
	}
	for _, ttl := range []string{"59s", "9m", "11m"} {
		_, err := m.Extend(t.Context(), "", true, ttl)
		assertErrorCode(t, err, "validation_failed")
	}
	m.gateMu.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := m.Extend(t.Context(), "live", false, "1m")
		done <- err
	}()
	now = base.ExpiresAt
	m.gateMu.Unlock()
	assertErrorCode(t, <-done, "gate_not_found")
	now = base.ExpiresAt.Add(-2 * time.Minute)

	// A destination directory forces the atomic replace to fail after staging.
	blocked := filepath.Join(paths.StateDir, store.GateStateFile)
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Extend(t.Context(), "", true, "1m"); err == nil {
		t.Fatal("extend succeeded without persisting")
	}
	if live := m.runtime.Leases["live"]; live.ExpiresAt != base.ExpiresAt || !live.WarnedExpiring || len(sink.events) != 0 {
		t.Fatalf("failed write modified live state or events: %+v %+v", live, sink.events)
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteGateRuntimeState(state, *m.runtime); err != nil {
		t.Fatal(err)
	}
	views, err := m.Extend(t.Context(), "", true, "1m")
	if err != nil || len(views) != 1 || views[0].Name != "live" || views[0].ExpiresAt != base.ExpiresAt.Add(time.Minute) {
		t.Fatalf("extend all = %+v, %v", views, err)
	}
	disk, _, err := store.ReadGateRuntimeState(state)
	if err != nil || disk.Leases["live"] != m.runtime.Leases["live"] || disk.Leases["live"].WarnedExpiring ||
		!disk.Leases["pending"].WarnedExpiring || !disk.Leases["failed"].WarnedExpiring || !disk.Leases["expired"].WarnedExpiring {
		t.Fatalf("unexpected committed lease state: %+v, %v", disk.Leases, err)
	}
	if len(sink.events) != 1 || !sink.events[0].RearmWarning || sink.events[0].EventType != "gate_expiring" {
		t.Fatalf("events = %+v", sink.events)
	}
	m.emit(canceledGateContext(), GateEvent{EventType: "gate_closed"})
	if sink.err != nil {
		t.Fatalf("event inherited client cancellation: %v", sink.err)
	}
	now = views[0].ExpiresAt
	_, err = m.Extend(t.Context(), "", true, "1m")
	assertErrorCode(t, err, "gate_not_found")
}

func canceledGateContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}
