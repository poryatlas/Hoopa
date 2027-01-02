package wire

import (
	"encoding/json"
	"testing"
)

type serviceVectors struct {
	Leases                                         []struct{ Lease, Hash string }
	Invalid                                        []string
	Inspect, Proof, Prepare, Status, Cancel, Ready string
}

func TestGoldenServices(t *testing.T) {
	v := golden[serviceVectors](t, "services")
	if len(v.Leases) != 6 || len(v.Invalid) != 15 {
		t.Fatal("service fixtures")
	}
	for _, tc := range v.Leases {
		var lease Lease
		if strict([]byte(tc.Lease), &lease) != nil || !lease.ValidMetadata() {
			t.Fatal("valid grant rejected")
		}
		raw, err := json.Marshal(lease)
		if err != nil || string(raw) != tc.Lease {
			t.Fatal("grant bytes", err)
		}
		p := golden[policyVectors](t, "policy").Policy
		p.Inbound.ActiveLeases = []Lease{lease}
		digest, err := PolicyDigest(p)
		if err != nil || digest != tc.Hash {
			t.Fatal("policy digest", digest, err)
		}
	}
	for _, invalid := range v.Invalid {
		var l Lease
		if strict([]byte(invalid), &l) == nil && l.ValidMetadata() {
			t.Fatal("accepted invalid grant", invalid)
		}
	}
	for _, entry := range []struct {
		body string
		dst  any
	}{
		{v.Inspect, &InspectRequest{}}, {v.Proof, &InspectResponse{}},
		{v.Prepare, &CertificateRequest{}}, {v.Status, &CertificateRequest{}},
		{v.Cancel, &CertificateRequest{}}, {v.Ready, &CertificateResponse{}},
	} {
		if strict([]byte(entry.body), entry.dst) != nil {
			t.Fatal("invalid schema", entry.body)
		}
		raw, err := json.Marshal(entry.dst)
		if err != nil || string(raw) != entry.body {
			t.Fatal("serialization", err)
		}
	}
}
