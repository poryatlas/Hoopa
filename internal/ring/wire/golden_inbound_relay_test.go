package wire

import (
	"encoding/json"
	"maps"
	"net/netip"
	"slices"
	"testing"
)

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

type inboundVectors struct {
	Sources []struct {
		Name, Peer string
		Filters    string `json:"source_filters"`
		Tags       []string
		Allow      bool
	}
	Denied  []uint16 `json:"denied_targets"`
	Targets []struct {
		Name, Target string
		Allow        bool
	}
	Deadlines []struct {
		Opened    uint64 `json:"opened_at"`
		Requested uint64 `json:"requested_end"`
		Max       uint64 `json:"max_ttl"`
		Inbound   uint64 `json:"inbound_deadline"`
		Policy    uint64 `json:"policy_deadline"`
		Window    bool
		Identity  uint64  `json:"identity_expiry"`
		Expires   uint64  `json:"expires_at"`
		Reason    *string `json:"shortened_by"`
	}
	Leases []string
	Steps  []struct {
		Operation, Error string
		ID               string  `json:"lease_id"`
		Expected         *uint64 `json:"expected_lease_revision"`
		Active           []string
		Survivor         string `json:"surviving_stream"`
	}
	Withdrawals []struct {
		Reason  string
		Forward bool
	}
}

func TestGoldenInbound(t *testing.T) {
	v := golden[inboundVectors](t, "inbound")
	if len(v.Sources) != 12 || len(v.Targets) != 15 || len(v.Deadlines) != 6 || len(v.Leases) != 4 || len(v.Steps) != 6 || len(v.Withdrawals) != 4 {
		t.Fatal("inbound inventory")
	}
	for _, tc := range v.Sources {
		filters := checkContractBytes[[3]SourceFilter](t, tc.Filters)
		applicable, allowed := 0, tc.Peer != ""
		for _, f := range filters {
			if !normalizeFilter(&f) {
				t.Fatal(tc.Name)
			}
			if f.State == "omitted" {
				continue
			}
			applicable++
			allowed = allowed && (slices.Contains(f.Peers, tc.Peer) || slices.ContainsFunc(tc.Tags, func(tag string) bool { return slices.Contains(f.Tags, tag) }))
		}
		if (applicable > 0 && allowed) != tc.Allow {
			t.Fatal(tc.Name)
		}
	}
	for _, tc := range v.Targets {
		ap, err := netip.ParseAddrPort(tc.Target)
		valid := err == nil && ap.String() == tc.Target && ap.Port() != 0 && (ap.Addr().String() == "127.0.0.1" || ap.Addr().String() == "::1") && !slices.Contains(v.Denied, ap.Port())
		if valid != tc.Allow {
			t.Fatal(tc.Name)
		}
	}
	for _, d := range v.Deadlines {
		end := min(d.Requested, d.Opened+d.Max, d.Inbound, d.Policy, d.Identity)
		why := ""
		switch end {
		case d.Requested:
		case d.Opened + d.Max:
			why = "max_ttl"
		case d.Inbound:
			why = "inbound_deadline"
		case d.Policy:
			why = "session_deadline"
			if d.Window {
				why = "window_end"
			}
		case d.Identity:
			why = "identity_expiry"
		}
		if d.Expires != end || (d.Reason == nil) != (why == "") || d.Reason != nil && *d.Reason != why {
			t.Fatal("deadline", end, why)
		}
	}
	var leases []Lease
	for _, s := range v.Leases {
		leases = append(leases, checkContractBytes[Lease](t, s))
	}
	a, b, extended, reopened := leases[0], leases[1], leases[2], leases[3]
	if a.LeaseID != extended.LeaseID || a.LeaseRevision+1 != extended.LeaseRevision || extended.NotAfterUnixMS <= a.NotAfterUnixMS || reopened.ListenPort != a.ListenPort || a.LeaseID == reopened.LeaseID {
		t.Fatal("lease identity")
	}
	live := map[string]*Lease{a.LeaseID: &a, b.LeaseID: &b}
	for _, step := range v.Steps {
		l := live[step.ID]
		code := ""
		switch {
		case step.Expected != nil && (l == nil || *step.Expected != l.LeaseRevision):
			code = "lease_revision_mismatch"
		case step.Operation == "extend" && step.Expected != nil:
			live[step.ID] = &extended
		case step.Operation == "close":
			delete(live, step.ID)
		case step.Operation == "reopen" && l == nil && step.ID == reopened.LeaseID:
			live[step.ID] = &reopened
		default:
			t.Fatal(step.Operation)
		}
		if code != step.Error || !slices.Equal(slices.Sorted(maps.Keys(live)), step.Active) || live[step.Survivor] != &b {
			t.Fatal(step)
		}
	}
	for _, w := range v.Withdrawals {
		if w.Forward {
			t.Fatal(w.Reason)
		}
	}
}

type relayVectors struct {
	Admission []struct {
		Name, Policy, Error           string
		Grant, Disabled, Fresh, Guard bool
		Generation                    uint64
	}
	Edits    []struct{ Body, Readback string }
	Receipts []struct {
		Body, Error string
		Force       bool `json:"force_exit"`
	}
	Cold []struct {
		Prefs string
		Allow bool
	} `json:"cold_start"`
	Samples []struct {
		AP     uint64  `json:"a_packets"`
		AB     uint64  `json:"a_bytes"`
		BP     uint64  `json:"b_packets"`
		BB     uint64  `json:"b_bytes"`
		Active *uint64 `json:"active_count"`
		Deltas *string `json:"directional_deltas"`
	}
}
type relayPrefs struct {
	RelayServerPort            *uint16
	RelayServerStaticEndpoints []netip.AddrPort
}
type relayEdit struct {
	RelayServerPortSet, RelayServerStaticEndpointsSet bool
	relayPrefs
}

func TestGoldenRelay(t *testing.T) {
	v := golden[relayVectors](t, "relay")
	if len(v.Admission) != 12 || len(v.Edits) != 2 || len(v.Receipts) != 7 || len(v.Cold) != 5 || len(v.Samples) != 4 {
		t.Fatal("relay inventory")
	}
	for _, tc := range v.Admission {
		var r Relay
		err := json.Unmarshal([]byte(tc.Policy), &r)
		if err == nil {
			checkContractBytes[Relay](t, tc.Policy)
		}
		code := ""
		switch {
		case err != nil || r.UDPPort == nil || *r.UDPPort < 1024:
			code = "invalid_request"
		case tc.Generation <= 1:
			code = "generation_mismatch"
		case !tc.Guard:
			code = "relay_suspend_guard_unavailable"
		case !tc.Grant || tc.Disabled || !tc.Fresh:
			code = "relay_unavailable"
		}
		if code != tc.Error {
			t.Fatal(tc.Name, code)
		}
	}
	for j, tc := range v.Edits {
		edit := checkContractBytes[relayEdit](t, tc.Body)
		p := checkContractBytes[relayPrefs](t, tc.Readback)
		if !edit.RelayServerPortSet || !edit.RelayServerStaticEndpointsSet || (j == 1) != (p.RelayServerPort == nil && len(p.RelayServerStaticEndpoints) == 0) {
			t.Fatal("preference masks")
		}
		b, _ := json.Marshal(edit.relayPrefs)
		if string(b) != tc.Readback {
			t.Fatal("preference readback")
		}
	}
	for _, tc := range v.Receipts {
		r := checkContractBytes[RelayRevocation](t, tc.Body)
		ok := r.SessionsZero != nil && *r.SessionsZero && r.PrefsCleared != nil && *r.PrefsCleared && r.UDPReleased != nil && *r.UDPReleased
		if ok == tc.Force || ok != (tc.Error == "") || !ok && tc.Error != "revocation_unconfirmed" {
			t.Fatal(tc.Body)
		}
	}
	for _, tc := range v.Cold {
		var p relayPrefs
		if (json.Unmarshal([]byte(tc.Prefs), &p) == nil && p.RelayServerPort == nil && len(p.RelayServerStaticEndpoints) == 0) != tc.Allow {
			t.Fatal(tc.Prefs)
		}
	}
	for j, s := range v.Samples {
		prev := v.Samples[max(0, j-1)]
		if j == 0 || s.AP < prev.AP || s.AB < prev.AB || s.BP < prev.BP || s.BB < prev.BB {
			if s.Deltas != nil || s.Active != nil {
				t.Fatal("missing baseline")
			}
			continue
		}
		if s.Deltas == nil || s.Active == nil {
			t.Fatal("missing deltas")
		}
		checkContractBytes[DirectionalDeltas](t, *s.Deltas)
		d := DirectionalDeltas{new(s.AP - prev.AP), new(s.AB - prev.AB), new(s.BP - prev.BP), new(s.BB - prev.BB)}
		b, _ := json.Marshal(d)
		if string(b) != *s.Deltas || (*s.Active == 1) != (s.AP != prev.AP || s.AB != prev.AB || s.BP != prev.BP || s.BB != prev.BB) {
			t.Fatal("directional counters")
		}
	}
}
