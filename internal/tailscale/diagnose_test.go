package tailscale

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestV4DoctorDiagnoseFixtures(t *testing.T) {
	t.Run("parses active paths, idle peers and measured netcheck flags", func(t *testing.T) {
		yes, no := true, false
		st := &RawStatus{
			BackendState: "Running",
			Peer: map[string]*RawPeer{
				"p1": {HostName: "macbook", DNSName: "macbook.tail1.ts.net.", Online: true, Active: true, CurAddr: "203.0.113.5:41641", Relay: "hkg"},
				"p2": {HostName: "phone", DNSName: "phone.tail1.ts.net.", Online: true, Active: false, CurAddr: "", Relay: "tok"},
				"p3": {HostName: "offline-box", DNSName: "offline.tail1.ts.net.", Online: false, Active: false},
				"p4": {DNSName: "tablet.tail1.ts.net.", Online: true, Active: true, Relay: "tok"},
				"p5": {DNSName: "relay.tail1.ts.net.", Online: true, Active: true, Relay: "tok", PeerRelay: "relay-via"},
				"p6": {DNSName: "unknown.tail1.ts.net.", Active: true},
			},
		}
		nc := &RawNetcheck{
			UDP:                   &yes,
			IPv4:                  &yes,
			IPv6:                  &no,
			MappingVariesByDestIP: &yes,
			CaptivePortal:         &no,
			PreferredDERP:         20,
			RegionLatency: map[string]float64{
				"20": 0.0354,    // seconds -> 35.4 ms
				"1":  185000000, // nanoseconds -> 185.0 ms
			},
		}

		conn := ParseConnectivity(st, nc)
		if conn == nil {
			t.Fatal("expected non-nil ConnectivitySummary")
		}
		if conn.UDP != &yes || conn.IPv4 != &yes || conn.IPv6 != &no || conn.SymmetricNAT != &yes || conn.CaptivePortal != &no {
			t.Fatalf("unexpected netcheck flags: %+v", conn)
		}
		if conn.PreferredDERP != 20 || conn.PreferredDERPName != "DERP(20)" {
			t.Fatalf("unexpected preferred DERP: %d %q", conn.PreferredDERP, conn.PreferredDERPName)
		}
		if conn.DERPLatenciesMS["20"] != 35.4 || conn.DERPLatenciesMS["1"] != 185 {
			t.Fatalf("unexpected DERP latencies: %+v", conn.DERPLatenciesMS)
		}
		want := []string{"direct", "idle", "peer-relay", "derp", "unknown"}
		if len(conn.ActivePeers) != len(want) {
			t.Fatalf("active peers: %+v", conn.ActivePeers)
		}
		for i, peer := range conn.ActivePeers {
			if peer.Mode != want[i] {
				t.Fatalf("peer %s = %s, want %s", peer.DNSName, peer.Mode, want[i])
			}
		}
		if conn.ActivePeers[2].PeerRelay != "relay-via" {
			t.Fatalf("peer relay address lost: %+v", conn.ActivePeers[2])
		}

		raw, err := json.Marshal(ParseConnectivity(st, nil))
		if err != nil {
			t.Fatal(err)
		}
		var absent map[string]json.RawMessage
		if err := json.Unmarshal(raw, &absent); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"udp", "ipv4", "ipv6", "symmetric_nat", "captive_portal"} {
			if _, ok := absent[key]; ok {
				t.Fatalf("unmeasured %s present: %s", key, raw)
			}
		}
	})

	t.Run("ambient proxy conflict analyzer checks NO_PROXY for 100.64.0.0/10 and .ts.net", func(t *testing.T) {
		if adv := AnalyzeAmbientProxyConflicts([]string{"PATH=/usr/bin"}); len(adv) != 0 {
			t.Fatalf("expected no advisory without proxy env, got %v", adv)
		}
		if adv := AnalyzeAmbientProxyConflicts([]string{"HTTP_PROXY=http://127.0.0.1:7890", "NO_PROXY=localhost,127.0.0.1"}); !slices.Contains(adv, "ambient_proxy_hijack_risk") {
			t.Fatalf("expected ambient_proxy_hijack_risk when NO_PROXY omits tailnet, got %v", adv)
		}
		if adv := AnalyzeAmbientProxyConflicts([]string{"HTTPS_PROXY=http://127.0.0.1:7890", "NO_PROXY=127.0.0.1,100.64.0.0/10,.ts.net"}); len(adv) != 0 {
			t.Fatalf("expected no advisory when NO_PROXY covers both CGNAT and .ts.net, got %v", adv)
		}
	})

}

func TestV4DiagnoseExtraOutboundState(t *testing.T) {
	const stateName = "tailscaled.state"
	const key = "privkey:0808080808080808080808080808080808080808080808080808080808080848"
	const enrolled = `{"LoggedOut":false,"Config":{"NodeID":"n-fixture","PrivateNodeKey":"` + key + `"}}`
	stateJSON := func(t *testing.T, state map[string][]byte) string {
		t.Helper()
		data, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	profileState := func(prefs string) map[string][]byte {
		return map[string][]byte{
			"_current-profile": []byte("profile-1a2b"),
			"_profiles":        []byte(`{"1a2b":{"ID":"1a2b","Key":"profile-1a2b","NodeID":"n-fixture"}}`),
			"profile-1a2b":     []byte(prefs),
		}
	}
	for _, tc := range []struct {
		name       string
		files      map[string]string // nil leaves the directory absent
		authKey    bool
		stateReady bool
	}{
		{name: "missing directory"},
		{name: "empty directory", files: map[string]string{}},
		{name: "unrelated files and cache", files: map[string]string{"README.txt": "state", ".DS_Store": "", "derpmap.cached.json": `{}`}},
		{name: "empty state file", files: map[string]string{stateName: ""}},
		{name: "invalid JSON", files: map[string]string{stateName: `{`}},
		{name: "initial empty state object", files: map[string]string{stateName: `{}`}},
		{name: "unrecognized state key", files: map[string]string{stateName: stateJSON(t, map[string][]byte{"unrelated": []byte("present")})}},
		{name: "machine key only", files: map[string]string{stateName: stateJSON(t, map[string][]byte{"_machinekey": []byte(key)})}},
		{name: "missing current profile", files: map[string]string{stateName: stateJSON(t, map[string][]byte{"_current-profile": []byte("profile-1a2b")})}},
		{name: "malformed profile preferences", files: map[string]string{stateName: stateJSON(t, profileState(`{`))}},
		{name: "logged-out profile", files: map[string]string{stateName: stateJSON(t, profileState(strings.Replace(enrolled, `"LoggedOut":false`, `"LoggedOut":true`, 1)))}},
		{name: "zero node key", files: map[string]string{stateName: stateJSON(t, profileState(strings.Replace(enrolled, key, "privkey:"+strings.Repeat("0", 64), 1)))}},
		{name: "enrolled without auth key", files: map[string]string{stateName: stateJSON(t, profileState(enrolled))}, stateReady: true},
		{name: "empty directory with auth key", files: map[string]string{}, authKey: true},
		{name: "missing directory with auth key", authKey: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths, err := store.ResolvePaths(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			outbound := store.ExtraMihomoOutbound{Name: "corp", Hostname: "hoopa-corp"}
			if tc.authKey {
				outbound.AuthKeyFile = filepath.Join(t.TempDir(), "enroll.key")
				if err := os.WriteFile(outbound.AuthKeyFile, []byte("offline-fixture-key\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.files != nil {
				dir := filepath.Join(paths.StateDir, "tailscale", "egress", outbound.Name)
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				for name, data := range tc.files {
					if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			cfg := store.TailscaleConfig{
				SchemaVersion:        store.SchemaVersion,
				Mode:                 "disabled",
				ExtraMihomoOutbounds: []store.ExtraMihomoOutbound{outbound},
			}
			statuses, advisories := InspectExtraOutbounds(paths, cfg)
			if len(statuses) != 1 || statuses[0].Name != outbound.Name || statuses[0].StateDirReady != tc.stateReady || statuses[0].AuthKeyConfigured != tc.authKey {
				t.Fatalf("statuses = %+v, want %s state_dir_ready=%v auth_key_configured=%v", statuses, outbound.Name, tc.stateReady, tc.authKey)
			}
			var wantAdvisories []string
			if !tc.stateReady && !tc.authKey {
				wantAdvisories = []string{"extra_outbound_state_uninitialized"}
			}
			if !slices.Equal(advisories, wantAdvisories) {
				t.Fatalf("advisories = %v, want %v", advisories, wantAdvisories)
			}
		})
	}
}
