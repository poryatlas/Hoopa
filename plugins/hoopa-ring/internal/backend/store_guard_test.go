package backend

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
)

func privateDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}
func TestLockIdentity(t *testing.T) {
	dir := privateDir(t)
	f, err := lockIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := lockIdentity(dir); err != identityBusy {
		t.Fatalf("second lock: %v", err)
	}
	f.Close()
	if err := os.Link(filepath.Join(dir, "identity.lock"), filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := lockIdentity(dir); err != invalidConfig {
		t.Fatalf("multi-link: %v", err)
	}
}
func TestColdStore(t *testing.T) {
	for _, tc := range []struct {
		key   ipn.StateKey
		value string
		want  error
	}{
		{ipn.ServeConfigKey("abc"), `{"TCP":{"443":{"HTTPS":true}}}`, invalidConfig},
		{"profile-abc", `{"RelayServerPort":0}`, dirtyRelay},
		{"profile-abc", `{"RelayServerPort":4444}`, dirtyRelay},
		{"_daemon", `{"RelayServerStaticEndpoints":["192.0.2.1:44"]}`, dirtyRelay},
		{"profile-orphan", `{"RelayServerPort":7,"RelayServerPort":null}`, invalidConfig},
		{"profile-abc", `"unknown"`, invalidConfig},
		{"profile-abc", `{"unknown":true}`, invalidConfig},
		{"_profiles", `{"a":{"Key":"misc"}}`, invalidConfig},
		{"profile-abc", string(ipn.NewPrefs().ToBytes()), nil},
	} {
		dir := privateDir(t)
		data, err := json.Marshal(map[ipn.StateKey][]byte{tc.key: []byte(tc.value)})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "tailscaled.state"), data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := guardedStore(dir); err != tc.want {
			t.Errorf("%s: got %v, want %v", tc.key, err, tc.want)
		}
		if tc.want != nil {
			node := new(Server)
			_, code := node.Up(context.Background(), ipc.Up{Identity: "test", Dir: dir, Hostname: "synthetic"})
			if code != "relay_unavailable" || node.server != nil {
				t.Fatal("unsafe profile reached Start")
			}
		}
	}
}
func TestRelayClearingStore(t *testing.T) {
	base := new(mem.Store)
	s := &RelayClearingStore{base}
	if err := s.WriteState(ipn.ServeConfigKey("abc"), []byte("{}")); err != invalidConfig {
		t.Fatal("Serve configuration accepted")
	}
	p := ipn.NewPrefs()
	port := uint16(4242)
	p.RelayServerPort = &port
	p.RelayServerStaticEndpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:4242")}
	p.Hostname = "fixture"
	raw := p.ToBytes()
	before := bytes.Clone(raw)
	if err := s.WriteState("profile-abc", raw); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, before) || p.RelayServerPort == nil {
		t.Fatal("mutated live preferences")
	}
	persisted, err := base.ReadState("profile-abc")
	if err != nil {
		t.Fatal(err)
	}
	clean, err := prefs(persisted)
	if err != nil || clean.Hostname != "fixture" || clean.RelayServerPort != nil || len(clean.RelayServerStaticEndpoints) != 0 {
		t.Fatal("incorrect cold copy", err)
	}
	if err := s.WriteState("_machinekey", []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteState("profile-abc", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadState("profile-abc"); err != ipn.ErrStateNotExist {
		t.Fatal("delete failed")
	}
}
func TestIdentityAndLabIsolation(t *testing.T) {
	s := Server{expected: "tailnet", suffix: "fixture.ts.net"}
	if s.Identity().State != "stopped" || s.server != nil {
		t.Fatal("read started tsnet")
	}
	st := &ipnstate.Status{BackendState: "Running", CurrentTailnet: &ipnstate.TailnetStatus{StableID: "tailnet", MagicDNSSuffix: "Fixture.ts.net."}}
	s.update(st)
	if !s.Identity().Match {
		t.Fatal("expected identity denied")
	}
	st.CurrentTailnet.StableID = "wrong"
	s.update(st)
	if s.Identity().Match || s.Identity().State != "identity_mismatch" {
		t.Fatal("mismatch admitted")
	}
	st.CurrentTailnet.StableID = "tailnet"
	s.update(st)
	if s.Identity().Match {
		t.Fatal("mismatch recovered without teardown")
	}
	for _, url := range []string{"https://example.invalid", "https://localhost:443", "http://127.0.0.2", "https://127.0.0.1@example.invalid", "https://[::ffff:127.0.0.1]", "http://[::1]/path"} {
		s := Server{LabMode: true}
		if _, code := s.Up(context.Background(), ipc.Up{ControlURL: url, ControlCA: "fixture", Dir: privateDir(t), Identity: "test", Hostname: "fixture"}); code != "invalid_request" || s.server != nil {
			t.Fatal(url)
		}
	}
}

func TestConfirmedBinding(t *testing.T) {
	state := new(mem.Store)
	if err := state.WriteState(bindingKey, []byte("net-1")); err != nil {
		t.Fatal(err)
	}
	if got, ok := boundTailnet(state, ""); !ok || got != "net-1" {
		t.Fatal("missing stable binding")
	}
	if _, ok := boundTailnet(state, "net-2"); ok {
		t.Fatal("network substitution")
	}
}
