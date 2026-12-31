package backend

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
)

type loginRoundTripper func(*http.Request) (*http.Response, error)

func (f loginRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func loginFixture(t *testing.T) (*Server, *ipnstate.Status, *int) {
	t.Helper()
	st := &ipnstate.Status{BackendState: "NeedsLogin"}
	interactiveCalls := new(int)
	node := &Server{ref: "fixture", server: &tsnet.Server{Store: new(mem.Store)}}
	node.client = &local.Client{OmitAuth: true, Transport: loginRoundTripper(func(r *http.Request) (*http.Response, error) {
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		var data []byte
		code := http.StatusOK
		switch r.URL.Path {
		case "/localapi/v0/status":
			var err error
			data, err = json.Marshal(st)
			if err != nil {
				t.Fatal(err)
			}
		case "/localapi/v0/login-interactive":
			(*interactiveCalls)++
			st.AuthURL = "https://fixture.invalid/login"
			code = http.StatusNoContent
		default:
			t.Fatalf("unexpected local API call %s", r.URL.Path)
		}
		return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(data))}, nil
	})}
	node.update(st)
	return node, st, interactiveCalls
}

func runningLoginStatus(st *ipnstate.Status) {
	st.BackendState = "Running"
	st.AuthURL = ""
	st.CurrentTailnet = &ipnstate.TailnetStatus{StableID: "net-1", MagicDNSSuffix: "Fixture.ts.net."}
	st.Self = &ipnstate.PeerStatus{ID: "node-1", PublicKey: key.NewNode().Public()}
}

func assertUnbound(t *testing.T, node *Server) {
	t.Helper()
	if _, err := node.server.Store.ReadState(bindingKey); err != ipn.ErrStateNotExist {
		t.Fatalf("binding exists or could not be read: %v", err)
	}
	if s, lc, _, _ := node.OutboundNode(); node.Identity().Match || s != nil || lc != nil {
		t.Fatal("unconfirmed node admitted")
	}
}

func TestInteractiveLoginConfirmsAfterBrowser(t *testing.T) {
	node, st, starts := loginFixture(t)
	req := ipc.Login{Identity: "fixture"}
	if op, code := node.Login(t.Context(), req); code != "" || op.State != "auth_login" || op.AuthURL == "" {
		t.Fatalf("interactive login: %+v, %s", op, code)
	}
	assertUnbound(t, node)
	runningLoginStatus(st)
	node.update(st)
	id := node.Identity()
	if id.State != "needs_confirmation" || id.TailnetID != "net-1" || id.MagicDNSSuffix != "fixture.ts.net" ||
		id.SelfStableID != "node-1" || len(id.NodeKeyHash) != 64 {
		t.Fatalf("unexpected candidate: %+v", id)
	}
	assertUnbound(t, node)

	// A new companion opening the same store still requires confirmation.
	restarted, _, _ := loginFixture(t)
	restarted.server.Store = node.server.Store
	expected, ok := boundTailnet(restarted.server.Store, "")
	if !ok || expected != "" {
		t.Fatalf("reopened enrollment: %q, %t", expected, ok)
	}
	restarted.update(st)
	if id := restarted.Identity(); id.State != "needs_confirmation" {
		t.Fatalf("reopened identity: %+v", id)
	}
	assertUnbound(t, restarted)

	req.Confirm = id.TailnetID
	if op, code := node.Login(t.Context(), req); code != "" || op.State != "running" || op.AuthURL != "" || *starts != 1 {
		t.Fatalf("confirmation: %+v, %s, interactive calls=%d", op, code, *starts)
	}
	if id := node.Identity(); !id.Match || id.State != "running" || id.TailnetID != req.Confirm {
		t.Fatalf("confirmed identity: %+v", id)
	}
	if expected, ok := boundTailnet(node.server.Store, ""); !ok || expected != req.Confirm {
		t.Fatalf("persisted binding: %q, %t", expected, ok)
	}
}

func TestLoginResumesAlreadyObservedCandidate(t *testing.T) {
	node, st, starts := loginFixture(t)
	runningLoginStatus(st)
	node.update(st)
	before := node.Identity()
	op, code := node.Login(t.Context(), ipc.Login{Identity: "fixture"})
	if code != "" || op.State != "needs_confirmation" || op.ID == "" || op.AuthURL != "" ||
		*starts != 0 || node.expected != "" || !sameCandidate(before, node.Identity()) {
		t.Fatalf("resuming candidate: state=%q code=%q interactive calls=%d", op.State, code, *starts)
	}
	assertUnbound(t, node)
}

func TestInteractiveLoginRejectsUnverifiedCandidate(t *testing.T) {
	for _, tc := range []struct {
		name      string
		confirm   string
		authKey   string
		change    func(*ipnstate.Status)
		cancelled bool
		want      string
	}{
		{name: "key without confirmation", authKey: "fixture", want: "invalid_request"},
		{name: "wrong tailnet", confirm: "net-2", want: "invalid_request"},
		{name: "auth key", confirm: "net-1", authKey: "fixture", want: "invalid_request"},
		{name: "changed tailnet", confirm: "net-1", change: func(st *ipnstate.Status) { st.CurrentTailnet.StableID = "net-2" }, want: "plugin_not_ready"},
		{name: "changed DNS suffix", confirm: "net-1", change: func(st *ipnstate.Status) { st.CurrentTailnet.MagicDNSSuffix = "changed.ts.net" }, want: "plugin_not_ready"},
		{name: "changed node", confirm: "net-1", change: func(st *ipnstate.Status) { st.Self.ID = "node-2" }, want: "plugin_not_ready"},
		{name: "changed node key", confirm: "net-1", change: func(st *ipnstate.Status) { st.Self.PublicKey = key.NewNode().Public() }, want: "plugin_not_ready"},
		{name: "expired node key", confirm: "net-1", change: func(st *ipnstate.Status) { expired := time.Unix(1, 0); st.Self.KeyExpiry = &expired }, want: "plugin_not_ready"},
		{name: "no longer logged in", confirm: "net-1", change: func(st *ipnstate.Status) { st.BackendState = "NeedsLogin" }, want: "plugin_not_ready"},
		{name: "cancelled", confirm: "net-1", cancelled: true, want: "operation_timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node, st, starts := loginFixture(t)
			runningLoginStatus(st)
			node.update(st)
			if tc.change != nil {
				tc.change(st)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancelled {
				cancel()
			}
			req := ipc.Login{Identity: "fixture", Confirm: tc.confirm, AuthKey: tc.authKey}
			if _, code := node.Login(ctx, req); code != tc.want || *starts != 0 || node.expected != "" {
				t.Fatalf("confirm: %s, want %s, interactive calls=%d", code, tc.want, *starts)
			}
			assertUnbound(t, node)
		})
	}
}

func TestLoginPreservesExplicitExpectation(t *testing.T) {
	node, st, starts := loginFixture(t)
	req := ipc.Login{Identity: "fixture", AuthKey: "fixture"}
	if _, code := node.Login(t.Context(), req); code != "invalid_request" || *starts != 0 {
		t.Fatalf("auth key without a tailnet: %s", code)
	}
	assertUnbound(t, node)
	req.AuthKey, req.Confirm = "", "net-1"
	if op, code := node.Login(t.Context(), req); code != "" || op.State != "auth_login" || *starts != 1 {
		t.Fatalf("preconfirmed login: %+v, %s", op, code)
	}
	assertUnbound(t, node)
	runningLoginStatus(st)
	node.update(st)
	if id := node.Identity(); id.State != "running" || !id.Match {
		t.Fatalf("preconfirmed identity: %+v", id)
	}
	if expected, ok := boundTailnet(node.server.Store, ""); !ok || expected != req.Confirm {
		t.Fatalf("persisted binding: %q, %t", expected, ok)
	}
}

func TestLoginReadsAlreadyRunningIdentity(t *testing.T) {
	for _, tc := range []struct {
		expected, confirm, want string
	}{
		{want: "needs_confirmation"},
		{confirm: "net-1", want: "running"},
		{expected: "net-1", want: "running"},
	} {
		node, st, starts := loginFixture(t)
		node.expected = tc.expected
		runningLoginStatus(st)
		req := ipc.Login{Identity: "fixture", Confirm: tc.confirm}
		if op, code := node.Login(t.Context(), req); code != "" || op.State != tc.want || op.AuthURL != "" || *starts != 0 {
			t.Fatalf("already running: %+v, %s, interactive calls=%d", op, code, *starts)
		}
		if tc.want == "needs_confirmation" {
			assertUnbound(t, node)
		}
	}
}

func TestLoginRecoveryAfterLostConfirmation(t *testing.T) {
	node, st, _ := loginFixture(t)
	runningLoginStatus(st)
	node.update(st)
	req := ipc.Login{Identity: "fixture", Confirm: "net-1"}
	if _, code := node.Login(t.Context(), req); code != "" {
		t.Fatal(code)
	}

	// The daemon never got the response. The companion pin still forbids
	// switching networks, but cannot substitute for daemon confirmation.
	for _, changed := range []bool{false, true} {
		retry, current, calls := loginFixture(t)
		retry.server.Store = node.server.Store
		var ok bool
		retry.pinned, ok = boundTailnet(retry.server.Store, "")
		if !ok || retry.pinned != "net-1" {
			t.Fatal("missing companion pin")
		}
		*current = *st
		if changed {
			runningLoginStatus(current)
			current.CurrentTailnet.StableID = "net-2"
		}
		retry.update(current)
		if changed {
			if retry.Identity().State != "identity_mismatch" {
				t.Fatal("discarded companion pin")
			}
			continue
		}
		if id := retry.Identity(); id.Match || id.State != "needs_confirmation" {
			t.Fatal("companion-only binding bypassed confirmation")
		}
		if op, code := retry.Login(t.Context(), req); code != "" || op.State != "running" || *calls != 0 {
			t.Fatalf("failed to resume candidate: %s", code)
		}
	}
}

func TestLoginRejectsCandidateReplacedByObserver(t *testing.T) {
	node, st, _ := loginFixture(t)
	runningLoginStatus(st)
	node.update(st)
	st.Self.PublicKey = key.NewNode().Public()
	node.update(st)
	if _, code := node.Login(t.Context(), ipc.Login{Identity: "fixture", Confirm: "net-1"}); code == "" {
		t.Fatal("accepted a different node key after observation")
	}
	assertUnbound(t, node)
}
