package daemon

import (
	"encoding/json"
	"net"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestV4TailscaleNodeAttribution(t *testing.T) {
	ctx := t.Context()
	const node, pool = "hoopa-ts-default", "tailnet"
	const pinned, dispatcher = "private", "dispatch"
	var localBytes, subBytes atomic.Uint64
	start := time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano)
	f := newContractOps(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/connections":
			local, registered, zero := localBytes.Load(), subBytes.Load(), uint64(0)
			total := local + registered
			conn := func(id, inbound string, count *uint64, chain ...string) core.RawConnection {
				return core.RawConnection{
					ID: id, Start: start, Upload: count, Download: &zero, Chains: chain, Rule: "MATCH",
					Metadata: core.RawConnectionMetadata{
						InboundName: "hoopa-in::" + inbound, Host: "fixture.invalid", Process: "client", Network: "tcp",
					},
				}
			}
			_ = json.NewEncoder(w).Encode(core.RawConnectionsSample{
				UploadTotal: &total, DownloadTotal: &zero,
				Connections: []core.RawConnection{
					conn("local", dispatcher, &local, node, "hoopa-pool::"+pool),
					conn("registered", "main", &registered, contractFirst, contractGroup),
				},
			})
		case "/proxies/hoopa-route::" + pinned, "/proxies/hoopa-pool::" + pool:
			_ = json.NewEncoder(w).Encode(core.Group{Now: node, All: []string{node}})
		default:
			http.NotFound(w, r)
		}
	})
	s := f.server
	s.telemetryBarrier = make(chan struct{}, 1)
	telemetry, err := meter.Open(ctx, s.state)
	us1Must(t, err)
	s.telemetry = telemetry
	t.Cleanup(func() { us1Must(t, s.telemetry.Close()) })
	s.journalImporter = meter.NewJournalImporter(s.telemetry)

	tsCfg := store.DefaultTailscaleConfig()
	tsCfg.Mode = "userspace"
	tsCfg.Userspace.Outbound.Enabled = true
	us1Must(t, store.WriteTailscaleConfig(f.config, tsCfg))
	us1WriteYAML(t, f.config, store.PoolsFile, route.PoolsFile{
		SchemaVersion: store.SchemaVersion,
		Pools:         []route.Pool{{Name: pool, Tailscale: []string{"default"}}},
	})
	listenPort := func() uint16 {
		t.Helper()
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		us1Must(t, err)
		t.Cleanup(func() { us1Must(t, listener.Close()) })
		return uint16(listener.Addr().(*net.TCPAddr).Port)
	}
	f.writeRoutes(f.main,
		route.Route{
			Name: pinned, Type: route.Pinned, ListenPort: listenPort(), Tailscale: []string{"default"},
		},
		route.Route{
			Name: dispatcher, Type: route.RuleRouted, ListenPort: listenPort(), RuleMode: "rules", DefaultTarget: pool,
		},
	)
	f.stageCurrent(f.seedSecret())
	us1Must(t, store.WritePendingPubEvent(s.state, store.PendingPubEvent{
		TxID: "4444444444444444", Operation: "apply", Generation: s.current.Generation,
		SnapshotID: s.current.ActiveSnapshotID, ProvenanceID: s.current.ActiveProvenanceID,
		ProvenanceKnown: true, PublishedAt: time.Now().UTC(),
	}))
	runtime, err := core.ReadRuntime(s.state)
	us1Must(t, err)
	if runtime == nil {
		t.Fatal("missing mock controller runtime")
	}

	for _, group := range []string{pinned, pool} {
		var result struct{ Nodes []nodeView }
		readV4AttributionResponse(t, f, "/v1/groups/"+group+"/nodes", &result)
		if len(result.Nodes) != 1 {
			t.Fatalf("%s nodes = %+v", group, result.Nodes)
		}
		if got := result.Nodes[0]; got.Name != node || got.RawName != node || got.Subscription != "" || got.Type != "socks5" {
			t.Fatalf("%s node has incorrect attribution: %+v", group, got)
		}
	}
	var conns connectionSnapshot
	readV4AttributionResponse(t, f, "/v1/connections?pool="+pool+"&route="+dispatcher, &conns)
	if len(conns.Connections) != 1 {
		t.Fatalf("pool connections = %+v", conns.Connections)
	}
	if c := conns.Connections[0]; c.Route != dispatcher || c.Pool != pool || !slices.Contains(c.Chains, node) {
		t.Fatalf("local connection has incorrect route, pool or node: %+v", c)
	}

	pin, err := s.pinMeteringPublication(ctx)
	us1Must(t, err)
	if !pin.known || pin.nodes[contractFirst].registrationID == "" {
		t.Fatalf("subscription provenance was not loaded: %+v", pin.nodes)
	}
	client, err := s.controller(runtime)
	us1Must(t, err)
	defer client.CloseIdleConnections()
	reconciler := meter.NewReconciler(s.telemetry)
	var seq int64
	tick := func() {
		t.Helper()
		raw, err := client.RawConnections(ctx)
		us1Must(t, err)
		seq, err = s.commitConnectionsSample(ctx, reconciler, runtime, f.cfg.EffectiveMetering(), pin, seq, raw)
		us1Must(t, err)
	}
	tick()
	var before, afterLocal, afterSubscription meter.QuotaResponse
	readV4AttributionResponse(t, f, "/v1/quota", &before)
	localBytes.Store(73)
	tick()
	readV4AttributionResponse(t, f, "/v1/quota", &afterLocal)
	if len(before.Subscriptions) != 1 || len(afterLocal.Subscriptions) != 1 ||
		before.Subscriptions[0].RegistrationID != pin.nodes[contractFirst].registrationID ||
		afterLocal.Subscriptions[0].RawLocalDeltaBytes != before.Subscriptions[0].RawLocalDeltaBytes {
		t.Fatalf("local Tailscale traffic changed subscription quota: before=%+v after=%+v", before.Subscriptions, afterLocal.Subscriptions)
	}
	subBytes.Store(19)
	tick()
	readV4AttributionResponse(t, f, "/v1/quota", &afterSubscription)
	if len(afterSubscription.Subscriptions) != 1 ||
		afterSubscription.Subscriptions[0].RawLocalDeltaBytes != before.Subscriptions[0].RawLocalDeltaBytes+19 {
		t.Fatalf("registered subscription traffic did not accrue quota: %+v", afterSubscription.Subscriptions)
	}

	var usage meter.UsageResponse
	readV4AttributionResponse(t, f, "/v1/usage?by=pool&tz=utc", &usage)
	if !slices.ContainsFunc(usage.Items, func(item meter.UsageItem) bool {
		return item.Key == pool && item.TrafficClass == "proxied" && item.TelemetryStatus == "measured" &&
			item.TotalBytes != nil && *item.TotalBytes == 73
	}) {
		t.Fatalf("pool usage has no measured local Tailscale bytes: %+v", usage.Items)
	}
	readV4AttributionResponse(t, f, "/v1/usage?by=node&tz=utc", &usage)
	if !slices.ContainsFunc(usage.Items, func(item meter.UsageItem) bool {
		return item.Key == node && item.TotalBytes != nil && *item.TotalBytes == 73
	}) {
		t.Fatalf("node usage has no measured local Tailscale bytes: %+v", usage.Items)
	}

	publication, err := s.readOutagePublication(ctx)
	us1Must(t, err)
	inv, err := s.readOutageInventory(ctx, s.publishedRuntime.Load(), publication, runtime)
	us1Must(t, err)
	foundRoute := false
	for _, r := range inv.Routes {
		if r.Name == pinned {
			if r.IneligibleReason != "private_tailscale_outbound" || len(r.EligibleCandidates) != 0 {
				t.Fatalf("private route eligible for public outage probes: %+v", r)
			}
			foundRoute = true
			break
		}
	}
	if !foundRoute {
		t.Fatal("private route absent from outage inventory")
	}
	for _, p := range inv.Pools {
		if p.Name == pool {
			if p.IneligibleReason != "private_tailscale_outbound" || len(p.EligibleCandidates) != 0 {
				t.Fatalf("private pool eligible for public outage probes: %+v", p)
			}
			return
		}
	}
	t.Fatal("private pool absent from outage inventory")
}

func readV4AttributionResponse(t *testing.T, f *contractAPI, path string, data any) {
	t.Helper()
	rec := f.request(t.Context(), http.MethodGet, path, "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body)
	}
	envelope := struct{ Data json.RawMessage }{}
	us1Must(t, json.Unmarshal(rec.Body.Bytes(), &envelope))
	us1Must(t, json.Unmarshal(envelope.Data, data))
}
