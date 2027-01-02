package wire

import (
	"bytes"
	"encoding/hex"
	"math"
	"slices"
	"strings"
	"testing"
)

func testPolicy() Policy {
	global := SourceFilter{State: "restricted", Peers: []string{"p2", "p1", "p2"}}
	lease := Lease{Kind: "gate", Protocol: "tcp", LeaseID: "id2", LeaseRevision: math.MaxUint64, GateName: "web", ListenPort: 5001, Target: "127.0.0.1:80", SourceFilters: [3]SourceFilter{global, {State: "omitted"}, {State: "restricted", Tags: []string{"tag:z", "tag:a", "tag:a"}}}, TTLMS: 9000, NotAfterUnixMS: 10000}
	other := lease
	other.ListenPort = 5002
	other.LeaseID = "id1"
	return Policy{
		Deadline: Deadline{TTLMS: 9000, NotAfterUnixMS: 10000, IssuedAtUnixMS: 1000},
		Outbound: Outbound{Enabled: true, PolicyMode: "allowlist", AllowedPeers: []string{"p2", "p1", "p2"}, Aliases: map[string]string{"Host.": "p1"}},
		Inbound:  Inbound{Enabled: true, GlobalSourceFilter: global, DeniedTargets: []uint16{443, 22, 22}, ActiveLeases: []Lease{lease, other}},
		Relay:    Relay{StaticEndpoints: []string{"[::ffff:192.0.2.1]:7777", "192.0.2.1:7777"}},
	}
}

func TestCanonicalPolicy(t *testing.T) {
	p := testPolicy()
	raw, err := CanonicalPolicyJSON(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`{"deadline":{"issued_at_unix_ms":1000,"not_after_unix_ms":10000,"ttl_ms":9000}`, `"lease_revision":18446744073709551615`, `"allowed_peers":["p1","p2"]`, `"aliases":{"host":"p1"}`, `"denied_targets":[22,443]`, `"tags":["tag:a","tag:z"]`, `"static_endpoints":["192.0.2.1:7777"]`} {
		if !bytes.Contains(raw, []byte(key)) {
			t.Fatalf("missing %s: %s", key, raw)
		}
	}
	if p.Inbound.ActiveLeases[0].LeaseID != "id2" || p.Outbound.AllowedPeers[0] != "p2" || p.Inbound.DeniedTargets[0] != 443 {
		t.Fatal("mutated original policy")
	}
	hash, err := ComputePolicyHash(p)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := PolicyDigest(p)
	if err != nil || hex.EncodeToString(decode(digest, 32)) != hash {
		t.Fatal("digest encoding")
	}
	slices.Reverse(p.Inbound.ActiveLeases)
	p.Outbound.AllowedPeers = []string{"p1", "p2"}
	if got, _ := ComputePolicyHash(p); got != hash {
		t.Fatal("set order altered hash")
	}
	f := &p.Inbound.ActiveLeases[0].SourceFilters
	f[1], f[2] = f[2], f[1]
	if got, _ := ComputePolicyHash(p); got == hash {
		t.Fatal("layer order lost")
	}
	p = testPolicy()
	p.Diagnostics.Passive = true
	if got, _ := ComputePolicyHash(p); got == hash {
		t.Fatal("grant not bound")
	}
	p = testPolicy()
	p.Inbound.Deadline = &p.Deadline
	if got, _ := ComputePolicyHash(p); got == hash {
		t.Fatal("capability deadline not bound")
	}
}

func TestPolicyStatesAndLimits(t *testing.T) {
	p := testPolicy()
	p.Outbound.AllowedPeers = nil
	if _, err := CanonicalPolicyJSON(p); err == nil {
		t.Fatal("null list")
	}
	p.Outbound.AllowedPeers = []string{}
	p.Outbound.Aliases = map[string]string{}
	deny, err := ComputePolicyHash(p)
	if err != nil {
		t.Fatal(err)
	}
	p.Outbound.PolicyMode = "all_visible"
	all, err := ComputePolicyHash(p)
	if err != nil || deny == all {
		t.Fatal("all_visible confused with deny-all")
	}
	p.Outbound.AllowedPeers = []string{"a"}
	if _, err := CanonicalPolicyJSON(p); err == nil {
		t.Fatal("all_visible plus ID")
	}
	p = testPolicy()
	p.Outbound.Aliases = map[string]string{"localhost": "n-1"}
	if _, err := CanonicalPolicyJSON(p); err == nil {
		t.Fatal("accepted localhost alias")
	}
	p.Outbound.Aliases = map[string]string{"LOCALHOST.": "n-1"}
	if _, err := CanonicalPolicyJSON(p); err == nil {
		t.Fatal("accepted LOCALHOST. alias")
	}
	p = testPolicy()
	p.Inbound.ActiveLeases[0].GateName = "<&>"
	if data, _ := CanonicalPolicyJSON(p); !bytes.Contains(data, []byte("<&>")) {
		t.Fatal("escaped HTML")
	}
	p.Inbound.ActiveLeases[0].GateName = strings.Repeat("a", MaxPrepareBytes)
	if _, err := CanonicalPolicyJSON(p); err == nil {
		t.Fatal("policy cap")
	}
	if _, _, err := request("/v2/policy/prepare", PrepareRequest{Policy: p}); err == nil {
		t.Fatal("aggregate prepare cap")
	}
}
