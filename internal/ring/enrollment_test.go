package ring

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

type enrollmentPlugin struct {
	*testPlugin
	loginMu    sync.Mutex
	state      string
	identity   store.RingTailnetBinding
	logins     int
	changeNode bool
}

func newEnrollment(t *testing.T, initial, yaml string) (*Manager, *enrollmentPlugin) {
	t.Helper()
	m, f, _ := ringFixture(t)
	binding := m.Snapshot().Binding
	if err := m.disk.ClearTailnetAfterLogout(binding); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(m.paths.ConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	if yaml != "" {
		if err := os.WriteFile(m.paths.RingConfigPath(), []byte(yaml), 0600); err != nil {
			t.Fatal(err)
		}
	}
	plugin := &enrollmentPlugin{testPlugin: f, state: initial, identity: binding}
	f.c.PluginTransport = plugin
	return m, plugin
}

func (p *enrollmentPlugin) Up(ctx context.Context, g uint64, req wire.UpRequest) (wire.UpResponse, error) {
	_, err := p.testPlugin.Up(ctx, g, req)
	return wire.UpResponse{OperationID: "up-id", BackendState: p.state}, err
}

func (p *enrollmentPlugin) Login(_ context.Context, g uint64, req wire.LoginRequest) (wire.LoginResponse, error) {
	p.loginMu.Lock()
	defer p.loginMu.Unlock()
	p.logins++
	if req.ConfirmTailnet != "" || p.up.ExpectedTailnet != "" {
		p.state = "running"
		if p.changeNode {
			p.identity.StableID = "replaced"
		}
		return wire.LoginResponse{OperationID: "confirm-id", BackendState: p.state}, p.call("login", g)
	}
	if p.state == "needs_confirmation" {
		return wire.LoginResponse{OperationID: "login-id", BackendState: p.state}, p.call("login", g)
	}
	p.state = "auth_login"
	return wire.LoginResponse{OperationID: "login-id", BackendState: p.state, AuthURL: "https://login.invalid/test"}, p.call("login", g)
}

func (p *enrollmentPlugin) Status(ctx context.Context, g uint64, summary bool) (wire.StatusResponse, error) {
	st, err := p.testPlugin.Status(ctx, g, summary)
	p.loginMu.Lock()
	defer p.loginMu.Unlock()
	match := p.state == "running"
	st.BackendState, st.IdentityMatch, st.LoginRequired = p.state, &match, p.state == "needs_login"
	if match || p.state == "needs_confirmation" {
		st.TailnetID, st.MagicDNSSuffix = p.identity.TailnetID, p.identity.MagicDNSSuffix
		st.SelfStableID, st.NodeKeyHash = p.identity.StableID, p.identity.NodeKeyHash
	}
	return st, err
}

func (p *enrollmentPlugin) signIn(t *testing.T) {
	t.Helper()
	p.loginMu.Lock()
	p.state = "needs_confirmation"
	p.loginMu.Unlock()
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		if p.m.Snapshot().Phase == "needs_confirmation" {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("expected candidate, got %q", p.m.Snapshot().Phase)
}

func assertUnbound(t *testing.T, m *Manager) {
	t.Helper()
	st, err := m.disk.Snapshot()
	a, _ := m.Status(t.Context())
	if err != nil || st.Binding != (store.RingTailnetBinding{}) || a.Effective != (wire.Capabilities{}) ||
		a.Binding != (store.RingTailnetBinding{}) || a.IdentityAndDirectory.TailnetID != "" || a.IdentityAndDirectory.IdentityMatch {
		t.Fatalf("unexpected authorization during %q: %v", a.Phase, err)
	}
}

func TestLoginFirstInteractiveConfirmation(t *testing.T) {
	m, p := newEnrollment(t, "needs_login", "schema_version: v2\nmode: bidirectional\nschedule: {max_session: 45m}\n")
	if err := m.disk.SetManualStop(store.RingStop{Active: true, RecordedAt: time.Now().UTC(), Reason: "down"}); err != nil {
		t.Fatal(err)
	}
	first, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID()})
	if err != nil || first.State != "pending" || first.URL == "" || first.ID != "login-id" || first.AuthGeneration != 1 ||
		!first.ConfirmationRequired || first.Expires == nil || first.Expires.After(time.Now().Add(5*time.Minute)) {
		t.Fatalf("start: %q, %v", first.State, err)
	}
	retry := LoginRequest{ID: wire.NewID(), Expected: first.AuthGeneration}
	pending, err := m.Login(t.Context(), retry)
	if err != nil || pending.URL != "" || pending.ID != first.ID || !pending.Expires.Equal(*first.Expires) || p.logins != 1 {
		t.Fatalf("did not reuse pending login: %v", err)
	}
	assertUnbound(t, m)
	p.signIn(t)
	assertUnbound(t, m)
	if !m.Snapshot().ManualStop.Active {
		t.Fatal("login released stop before confirmation")
	}
	candidate, err := m.Login(t.Context(), retry)
	if err != nil || candidate.State != "needs_confirmation" || candidate.ID != first.ID || candidate.TailnetID != "tn" ||
		candidate.MagicDNSSuffix != "lab.ts.net" || candidate.URL != "" || !candidate.ConfirmationRequired ||
		!candidate.Expires.Equal(*first.Expires) || candidate.AuthGeneration != first.AuthGeneration {
		t.Fatalf("missing login candidate: %v", err)
	}
	for _, bad := range []LoginRequest{
		{Expected: 1, ConfirmTailnet: "tn"},
		{Expected: 1, ConfirmTailnet: "other", OperationID: first.ID},
		{Expected: 1, ConfirmTailnet: "tn", AuthKey: "fake", OperationID: first.ID},
		{Expected: 0, ConfirmTailnet: "tn", OperationID: first.ID},
		{Expected: 1, ConfirmTailnet: "tn", OperationID: "other"},
	} {
		if _, err := m.Login(t.Context(), bad); err == nil || p.logins != 1 {
			t.Fatal("invalid or stale confirmation reached plugin")
		}
		assertUnbound(t, m)
	}
	accept := LoginRequest{ID: wire.NewID(), Expected: first.AuthGeneration, ConfirmTailnet: candidate.TailnetID, OperationID: first.ID}
	done, err := m.Login(t.Context(), accept)
	if err != nil || done.State != "confirmed" || done.ID != first.ID || done.URL != "" || done.AuthGeneration != 2 {
		t.Fatalf("confirm: %q, %v", done.State, err)
	}
	a := m.Snapshot()
	if a.Phase != "stopped" || a.Binding != p.identity || a.Binding.TemplateArmed || !a.ManualStop.Active ||
		a.Desired != (wire.Capabilities{}) || a.Effective != (wire.Capabilities{}) ||
		len(a.Inbound.ActiveLeases) != 0 || p.up.Deadline.TTLMS != uint64((5*time.Minute).Milliseconds()) {
		t.Fatalf("unexpected policy after AuthN-only confirmation: phase=%s armed=%v manualStop=%v desired=%v effective=%v ttl=%d",
			a.Phase, a.Binding.TemplateArmed, a.ManualStop.Active, a.Desired, a.Effective, p.up.Deadline.TTLMS)
	}
	if _, err := m.Login(t.Context(), accept); err == nil || p.logins != 2 {
		t.Fatal("replayed confirmation")
	}
}

func TestLoginObservedBetweenUpAndLogin(t *testing.T) {
	const yaml = "schema_version: v2\nmode: outbound-only\n"
	m, p := newEnrollment(t, "needs_login", yaml)
	commitRingYAMLForTest(t, m.paths, yaml, 0)
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true}); !errors.Is(err, ErrNeedsLogin) {
		t.Fatal(err)
	}
	p.loginMu.Lock()
	p.state = "needs_confirmation"
	p.loginMu.Unlock()
	result, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 1})
	if err != nil || result.State != "needs_confirmation" || result.ID != "login-id" || !result.ConfirmationRequired ||
		result.URL != "" || result.TailnetID != p.identity.TailnetID || p.logins != 1 {
		t.Fatalf("resuming observed candidate: state=%q err=%v", result.State, err)
	}
	assertUnbound(t, m)
}

func TestLoginExistingUpPreservesRequest(t *testing.T) {
	m, p := newEnrollment(t, "needs_login", "")
	if err := m.SetMode(t.Context(), ModeRequest{ID: wire.NewID(), Up: true, Mode: "inbound-only", For: time.Minute}); !errors.Is(err, ErrNeedsLogin) {
		t.Fatal(err)
	}
	if _, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 1, AuthKey: "fake"}); !errors.Is(err, ErrIdentity) || p.logins != 0 {
		t.Fatalf("unbound key accepted: %v", err)
	}
	start, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 1})
	if err != nil || start.Expires == nil || start.Expires.UnixMilli() != int64(p.up.Deadline.NotAfterUnixMS) {
		t.Fatalf("changed deadline: %v", err)
	}
	p.signIn(t)
	if _, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 1, ConfirmTailnet: "tn", OperationID: start.ID}); err != nil {
		t.Fatal(err)
	}
	if p.launched.Load() != 1 || m.Snapshot().Effective != (wire.Capabilities{Inbound: true}) {
		t.Fatal("login replaced the pending up")
	}
}

func TestLoginCannotBindUnconfirmedIdentity(t *testing.T) {
	for _, tc := range []string{"untrusted-running", "changed-node", "changed-config", "cancel", "expired"} {
		t.Run(tc, func(t *testing.T) {
			initial := "needs_confirmation"
			if tc == "untrusted-running" {
				initial = "running"
			}
			m, p := newEnrollment(t, initial, "")
			start, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID()})
			if tc == "untrusted-running" {
				if !errors.Is(err, ErrIdentity) {
					t.Fatalf("unexpected running accepted: %v", err)
				}
				assertUnbound(t, m)
				return
			}
			if err != nil || start.State != "needs_confirmation" || start.ID != "up-id" || start.URL != "" || p.logins != 0 {
				t.Fatalf("resuming candidate: %q %v", start.State, err)
			}
			assertUnbound(t, m)
			switch tc {
			case "changed-node":
				p.changeNode = true
			case "changed-config":
				if err := os.WriteFile(m.paths.RingConfigPath(), []byte("schema_version: v2\nmode: inbound-only\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "cancel":
				if _, err := m.CancelLogin(t.Context(), wire.NewID(), start.ID); err != nil {
					t.Fatal(err)
				}
			case "expired":
				m.mu.Lock()
				m.child.enrollment.expires = time.Now().Add(-time.Second)
				m.mu.Unlock()
			}
			if _, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 1, ConfirmTailnet: "tn", OperationID: start.ID}); err == nil {
				t.Fatal("accepted stale candidate")
			}
			if tc != "changed-node" && p.logins != 0 {
				t.Fatal("stale request reached plugin")
			}
			assertUnbound(t, m)
		})
	}
}

func TestLoginExpectedTailnet(t *testing.T) {
	for _, pinned := range []bool{false, true} {
		cfg := "schema_version: v2\nmode: outbound-only\n"
		if pinned {
			cfg = "schema_version: v2\nmode: outbound-only\nnode: {tailnet_id: tn}\n"
		}
		m, p := newEnrollment(t, "needs_login", cfg)
		commitRingYAMLForTest(t, m.paths, cfg, 0)
		if pinned {
			if _, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID()}); !errors.Is(err, ErrStopped) || p.launched.Load() != 0 {
				t.Fatalf("direct login with pinned config: %v", err)
			}
		}
		if err := m.SetMode(t.Context(), ModeRequest{Up: true, ID: wire.NewID()}); !errors.Is(err, ErrNeedsLogin) {
			t.Fatal(err)
		}
		req := LoginRequest{ID: wire.NewID(), Expected: 1, AuthKey: "fake"}
		if !pinned {
			req.ConfirmTailnet = "tn"
		}
		if r, err := m.Login(t.Context(), req); err != nil || r.State != "confirmed" || !m.Snapshot().Binding.SameIdentity(p.identity) || !m.Snapshot().Binding.TemplateArmed {
			t.Fatalf("trusted login: %v", err)
		}
	}
}

func TestLoginDefaultRequestAndLockdown(t *testing.T) {
	m, p := newEnrollment(t, "needs_confirmation", "")
	if _, err := m.Lockdown(t.Context(), wire.NewID()); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 1}); !errors.Is(err, ErrLockdown) || p.launched.Load() != 0 {
		t.Fatalf("login bypassed lockdown: %v", err)
	}
	if err := m.Unlock(wire.NewID(), 1); err != nil {
		t.Fatal(err)
	}
	candidate, err := m.Login(t.Context(), LoginRequest{ID: wire.NewID(), Expected: 2})
	if err != nil || candidate.State != "needs_confirmation" || candidate.AuthGeneration != 3 ||
		p.up.Deadline.TTLMS != uint64((5*time.Minute).Milliseconds()) || m.Snapshot().Desired != (wire.Capabilities{}) {
		t.Fatalf("direct login AuthN-only grant: ttl=%d desired=%v err=%v", p.up.Deadline.TTLMS, m.Snapshot().Desired, err)
	}
	assertUnbound(t, m)
	cancelled, err := m.CancelLogin(t.Context(), wire.NewID(), candidate.ID)
	if err != nil || cancelled.State != "cancelled" || cancelled.AuthGeneration != 4 || m.Snapshot().Phase != "stopped" {
		t.Fatalf("cancel: %v", err)
	}
	assertUnbound(t, m)
}
