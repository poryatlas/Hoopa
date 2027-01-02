package ipc_test

import (
	"encoding/json"
	"net/netip"
	"os"
	"testing"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/gate"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/relay"
	"tailscale.com/ipn"
)

func loadVectors(t *testing.T, family string, dst any) {
	t.Helper()
	b, err := os.ReadFile("../../../../contracts/ring/v2/" + family + "/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if !ipc.ValidObject(b) || json.Unmarshal(b, dst) != nil {
		t.Fatal("invalid vectors", family)
	}
}

func checkContractBytes[T any](t *testing.T, body string) T {
	t.Helper()
	var value T
	if err := json.Unmarshal([]byte(body), &value); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(value)
	if err != nil || string(b) != body {
		t.Fatalf("contract bytes %s, want %s (%v)", b, body, err)
	}
	return value
}

func TestGoldenInbound(t *testing.T) {
	var v struct {
		Sources []struct {
			Name, Peer string
			Filters    string `json:"source_filters"`
			Tags       []string
			Allow      bool
		}
		Targets []struct {
			Name, Target string
			Allow        bool
		}
		Denied []uint16 `json:"denied_targets"`
		Leases []string
		Steps  []struct {
			ID       string  `json:"lease_id"`
			Expected *uint64 `json:"expected_lease_revision"`
			Error    string
			Survivor string `json:"surviving_stream"`
		}
		Deadlines []struct {
			Opened    uint64 `json:"opened_at"`
			Requested uint64 `json:"requested_end"`
			Max       uint64 `json:"max_ttl"`
			Inbound   uint64 `json:"inbound_deadline"`
			Policy    uint64 `json:"policy_deadline"`
			Identity  uint64 `json:"identity_expiry"`
			Expires   uint64 `json:"expires_at"`
		}
	}
	loadVectors(t, "inbound", &v)
	if len(v.Sources) != 12 || len(v.Targets) != 15 || len(v.Leases) != 4 || len(v.Deadlines) != 6 || len(v.Steps) != 6 {
		t.Fatal("inbound inventory")
	}
	for _, tc := range v.Sources {
		filters := checkContractBytes[[3]gate.SourceFilter](t, tc.Filters)
		ok, code := gate.EvaluateSourceFilters(filters, tc.Peer, tc.Tags)
		if ok != tc.Allow || ok != (code == "") {
			t.Fatal(tc.Name, code)
		}
	}
	for _, tc := range v.Targets {
		if _, err := gate.ValidateTarget(tc.Target, v.Denied); (err == nil) != tc.Allow {
			t.Fatal(tc.Name, err)
		}
	}
	for _, d := range v.Deadlines {
		if d.Expires != min(d.Requested, d.Opened+d.Max, d.Inbound, d.Policy, d.Identity) {
			t.Fatal(d)
		}
	}
	var leases []ipc.Lease
	for _, body := range v.Leases {
		leases = append(leases, checkContractBytes[ipc.Lease](t, body))
	}
	a, b, extended, reopened := leases[0], leases[1], leases[2], leases[3]
	if a.ID != extended.ID || a.Revision+1 != extended.Revision || a.Listen != reopened.Listen || a.ID == reopened.ID {
		t.Fatal("lease identity")
	}
	for j, step := range v.Steps {
		if step.Survivor != b.ID {
			t.Fatal("survivor")
		}
		if step.Expected != nil {
			current := extended.Revision
			if j == 0 {
				current = a.Revision
			}
			if (*step.Expected != current) != (step.Error == "lease_revision_mismatch") {
				t.Fatal("CAS", step)
			}
		}
	}
}

func TestGoldenRelay(t *testing.T) {
	var v struct {
		Admission []struct{ Name, Policy, Error string }
		Receipts  []struct {
			Body, Error string
			Force       bool `json:"force_exit"`
		}
		Cold []struct {
			Prefs string
			Allow bool
		} `json:"cold_start"`
		Edits   []struct{ Body, Readback string }
		Samples []struct {
			Deltas *string `json:"directional_deltas"`
			Active *uint64 `json:"active_count"`
		}
	}
	loadVectors(t, "relay", &v)
	if len(v.Admission) != 12 || len(v.Edits) != 2 || len(v.Receipts) != 7 || len(v.Cold) != 5 || len(v.Samples) != 4 {
		t.Fatal("relay inventory")
	}
	for _, tc := range v.Admission {
		var r ipc.Relay
		if err := json.Unmarshal([]byte(tc.Policy), &r); err != nil {
			if tc.Name != "out_of_range" {
				t.Fatal(err)
			}
			continue
		}
		checkContractBytes[ipc.Relay](t, tc.Policy)
		if (r.Port == nil || *r.Port < 1024) != (tc.Error == "invalid_request") {
			t.Fatal(tc.Name)
		}
	}
	for _, tc := range v.Receipts {
		r := checkContractBytes[relay.RevocationReceipt](t, tc.Body)
		if r.Confirmed() == tc.Force || r.Confirmed() != (tc.Error == "") || tc.Force && tc.Error != relay.ErrUnconfirmed.Error() {
			t.Fatal(tc.Body)
		}
	}
	for _, tc := range v.Cold {
		var p ipn.Prefs
		if (json.Unmarshal([]byte(tc.Prefs), &p) == nil && p.RelayServerPort == nil && len(p.RelayServerStaticEndpoints) == 0) != tc.Allow {
			t.Fatal(tc.Prefs)
		}
	}
	for _, tc := range v.Edits {
		var p ipn.MaskedPrefs
		if err := json.Unmarshal([]byte(tc.Body), &p); err != nil || !p.RelayServerPortSet || !p.RelayServerStaticEndpointsSet {
			t.Fatal("masks", err)
		}
		fields := struct {
			RelayServerPort            *uint16
			RelayServerStaticEndpoints []netip.AddrPort
		}{p.RelayServerPort, p.RelayServerStaticEndpoints}
		b, _ := json.Marshal(fields)
		if string(b) != tc.Readback {
			t.Fatal("readback", string(b))
		}
		edit, _ := json.Marshal(struct {
			RelayServerPortSet, RelayServerStaticEndpointsSet bool
			RelayServerPort                                   *uint16
			RelayServerStaticEndpoints                        []netip.AddrPort
		}{p.RelayServerPortSet, p.RelayServerStaticEndpointsSet, p.RelayServerPort, p.RelayServerStaticEndpoints})
		if string(edit) != tc.Body {
			t.Fatal("masked edit")
		}
	}
	for _, s := range v.Samples {
		if (s.Active == nil) != (s.Deltas == nil) {
			t.Fatal("unknown activity")
		}
		if s.Deltas != nil {
			checkContractBytes[relay.RelayDirectionDelta](t, *s.Deltas)
		}
	}
}
