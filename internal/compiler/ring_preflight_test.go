package compiler

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestRingServiceCompilerPreflight(t *testing.T) {
	f := newCompilerFixture(t)
	base := f.mustCompile()
	const declaration = `schema_version: v2
mode: inbound-only
inbound:
  presets:
    old: {port: 8443, target: "127.0.0.1:2200", allow_peers: [admin]}
  services:
    web: {protocol: https, port: 443, target: "127.0.0.1:3773", allow_peers: [phone]}
    db: {protocol: tcp, port: 6060, target: "[::1]:3306", allow_tags: [tag:ops]}
`
	f.write(f.cfg, store.RingConfigFile, []byte(declaration))
	next := f.mustCompile()
	if next.CoreInputsSHA256 != base.CoreInputsSHA256 || next.Manifest.SnapshotID != base.Manifest.SnapshotID ||
		next.DesiredInputsSHA256 == base.DesiredInputsSHA256 {
		t.Fatal("service declaration affected the core or was lost from the desired digest")
	}
	for _, port := range []uint16{443, 3773, 8443, 2200} {
		if _, err := f.compile(Options{RingReservedPorts: []uint16{port}}); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("ignored port %d: %v", port, err)
		}
	}
	gate := wire.Lease{
		Kind: "gate", Protocol: "tcp", GateName: "other", LeaseID: "temporary", LeaseRevision: 1, ListenPort: 5555, Target: "127.0.0.1:8000",
		SourceFilters: [3]wire.SourceFilter{{State: "omitted"}, {State: "omitted"}, {State: "restricted", Peers: []string{"admin"}}},
	}
	if err := PreflightRing(*next.Ring, nil, []wire.Lease{gate}); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*wire.Lease){
		func(l *wire.Lease) { l.GateName = "web" },
		func(l *wire.Lease) { l.ListenPort = 443 },
		func(l *wire.Lease) { l.Target = "[::1]:443" },
		func(l *wire.Lease) { l.ListenPort = 3773 },
	} {
		l := gate
		change(&l)
		if err := PreflightRing(*next.Ring, nil, []wire.Lease{l}); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("ignored live conflict %+v: %v", l, err)
		}
	}
	l := gate
	l.Kind, l.Protocol, l.GateName, l.ListenPort, l.Target = "service", "https", "web", 443, "127.0.0.1:3773"
	l.ServiceID, l.ServiceRevision, l.GrantSeq, l.FQDN, l.TargetProof = "app", 1, 1, "test.lab.ts.net", strings.Repeat("a", 64)
	if err := PreflightRing(*next.Ring, nil, []wire.Lease{l}); err != nil {
		t.Fatalf("self-conflict %v", err)
	}
	// A service still waiting to be withdrawn also reserves its name and
	// listener against a new preset, even if absent from desired services.
	for _, tc := range []struct {
		name string
		port uint16
	}{{"old", 5555}, {"removed", 8443}, {"removed", 2200}} {
		l.GateName, l.ListenPort = tc.name, tc.port
		if err := PreflightRing(*next.Ring, nil, []wire.Lease{l}); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("ignored live service and preset conflict: %v", err)
		}
	}
}

func TestRingServicePreflightAggregateLimits(t *testing.T) {
	c := store.DefaultRingConfig()
	for i := range 64 {
		c.Inbound.Services[fmt.Sprintf("s%d", i)] = store.RingService{
			Protocol: "https", Port: uint16(5000 + i), Target: "127.0.0.1:3773", Resume: "manual",
			RingSources: store.RingSources{AllowPeers: []string{"admin"}},
		}
	}
	if err := PreflightRing(c, nil, nil); err != nil {
		t.Fatal(err)
	}
	c.Inbound.Presets["extra"] = store.RingPreset{Port: 443, Target: "127.0.0.1:3773"}
	if err := PreflightRing(c, nil, nil); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("accepted 65 combined entries: %v", err)
	}
	delete(c.Inbound.Presets, "extra")
	for i := range 128 {
		c.Inbound.AllowPeers = append(c.Inbound.AllowPeers, fmt.Sprintf("n%03d%s", i, strings.Repeat("x", 115)))
	}
	if err := PreflightRing(c, nil, nil); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("accepted oversized v2 envelope: %v", err)
	}
}
