package doctor

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
)

func hasFinding(findings []DiagnosticFinding, code string) (DiagnosticFinding, bool) {
	for _, f := range findings {
		if f.Code == code {
			return f, true
		}
	}
	return DiagnosticFinding{}, false
}

func TestRingDoctor(t *testing.T) {
	baseNow := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	obsMS := uint64(baseNow.UnixMilli())
	freshEv := wire.PrivateEvidence{
		Source: "ipn", ObservedAtUnixMS: &obsMS, AgeMS: Ptr(uint64(0)),
		Freshness: "fresh", Confidence: "high", Coverage: "complete",
	}

	t.Run("all_15_deterministic_root_cause_rules", func(t *testing.T) {
		// 1. direct_to_derp
		f := EvaluateRootCauses(RootCauseInput{
			Now: baseNow, ObservationGeneration: 4,
			PathDegradations: []PathTransitionEvidence{{
				PeerAlias: "alpha", ObservationGeneration: 4,
				PreviousPath: "direct", CurrentPath: "derp", ConfirmedSamples: 2, ActiveTraffic: true,
				Region: Ptr(uint16(1)), BaselineRTTMS: Ptr(12.0), CurrentRTTMS: Ptr(58.0), DurationSec: Ptr(uint64(45)),
			}},
		})
		if got, ok := hasFinding(f, "direct_to_derp"); !ok || got.ScopeKind != "ring_peer" || got.RecommendedAction != "hoopa ring netcheck" {
			t.Fatalf("rule 1 direct_to_derp failed: %+v", f)
		}
		// Negative: derp_likely alone MUST NOT fire direct_to_derp!
		fNeg := EvaluateRootCauses(RootCauseInput{
			Now: baseNow, ObservationGeneration: 4,
			PathDegradations: []PathTransitionEvidence{{
				PeerAlias: "alpha", ObservationGeneration: 4,
				PreviousPath: "direct", CurrentPath: "derp_likely", ConfirmedSamples: 3, ActiveTraffic: true,
			}},
		})
		if _, ok := hasFinding(fNeg, "direct_to_derp"); ok {
			t.Fatal("derp_likely must not trigger direct_to_derp")
		}

		// 2. udp_restricted (2 fresh same-gen UDP round-trip failures + DERP success, even with udp_send_ok=true)
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, ObservationGeneration: 5,
			NetcheckReports: []wire.NetcheckResponse{
				{
					Source: "node", ObservationGeneration: 5, Freshness: "fresh",
					NAT:         wire.NAT{UDP: Ptr(false), UDPSendOK: Ptr(true)},
					DERPRegions: []wire.DERPRegion{{ID: 1, LatencyMS: Ptr(22.0)}},
				},
				{
					Source: "standalone", ObservationGeneration: 5, Freshness: "fresh",
					NAT:         wire.NAT{UDP: Ptr(false), UDPSendOK: Ptr(true)},
					DERPRegions: []wire.DERPRegion{{ID: 1, LatencyMS: Ptr(24.0)}},
				},
			},
		})
		if got, ok := hasFinding(f, "udp_restricted"); !ok || got.Observed == nil || got.Observed.NAT == nil ||
			got.Observed.NAT.UDP == nil || *got.Observed.NAT.UDP || got.Observed.NAT.UDPSendOK == nil || !*got.Observed.NAT.UDPSendOK {
			t.Fatalf("rule 2 udp_restricted failed: %+v", f)
		}

		// 3. destination_dependent_nat (2 fresh same-gen reports with MappingVariesByDestination=true)
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, ObservationGeneration: 5,
			NetcheckReports: []wire.NetcheckResponse{
				{Source: "node", ObservationGeneration: 5, Freshness: "fresh", NAT: wire.NAT{MappingVariesByDestination: Ptr(true)}},
				{Source: "standalone", ObservationGeneration: 5, Freshness: "fresh", NAT: wire.NAT{MappingVariesByDestination: Ptr(true)}},
			},
		})
		if _, ok := hasFinding(f, "destination_dependent_nat"); !ok {
			t.Fatalf("rule 3 destination_dependent_nat failed: %+v", f)
		}

		// 4. peer_control_offline (Online=false + LastSeen + failed probe; timeout alone insufficient)
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow,
			PeerOffline: &PeerOfflineEvidence{
				PeerAlias: "beta", Online: Ptr(false), LastSeenUnixMS: Ptr(uint64(baseNow.Add(-time.Minute).UnixMilli())), ProbeFailed: true,
			},
		})
		if _, ok := hasFinding(f, "peer_control_offline"); !ok {
			t.Fatalf("rule 4 peer_control_offline failed: %+v", f)
		}
		fNeg = EvaluateRootCauses(RootCauseInput{
			Now: baseNow,
			PeerOffline: &PeerOfflineEvidence{
				PeerAlias: "beta", Online: nil, LastSeenUnixMS: nil, ProbeFailed: true,
			},
		})
		if _, ok := hasFinding(fNeg, "peer_control_offline"); ok {
			t.Fatal("timeout without Online=false and LastSeen must not fire peer_control_offline")
		}

		// 5. handshake_stale (visible idle peer, no business, handshake older than observation window)
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow,
			HandshakeStale: []HandshakeStaleEvidence{{
				PeerAlias: "gamma", Visible: true, Path: "idle", BusinessActive: false,
				LastHandshakeUnixMS: Ptr(uint64(baseNow.Add(-10 * time.Minute).UnixMilli())),
			}},
		})
		if got, ok := hasFinding(f, "handshake_stale"); !ok || got.Severity != "info" || got.Observed.DurationSec == nil || *got.Observed.DurationSec != 600 {
			t.Fatalf("rule 5 handshake_stale failed: %+v", f)
		}

		// 6. derp_regions_slow (tested in dedicated boundary subtest too)
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, ObservationGeneration: 7,
			DERPRegionSamples: []DERPRegionSlowSample{
				{RegionID: 1, ObservationGeneration: 7, BaselineSamples: 5, BaselineMS: 20, CurrentMS: 75, ObservedAt: baseNow.Add(-2 * time.Minute)},
				{RegionID: 2, ObservationGeneration: 7, BaselineSamples: 6, BaselineMS: 30, CurrentMS: 90, ObservedAt: baseNow.Add(-time.Minute)},
				{RegionID: 3, ObservationGeneration: 7, BaselineSamples: 5, BaselineMS: 40, CurrentMS: 100, ObservedAt: baseNow},
			},
		})
		if _, ok := hasFinding(f, "derp_regions_slow"); !ok {
			t.Fatalf("rule 6 derp_regions_slow failed: %+v", f)
		}

		// 7. peer_rtt_high (with and without comparable peers)
		fWithCtrl := EvaluateRootCauses(RootCauseInput{
			Now: baseNow, ObservationGeneration: 7,
			PeerRTTHigh: []PeerRTTHighEvidence{{
				PeerAlias: "alpha", Path: "direct", ObservationGeneration: 7,
				BaselineRTTs:          []float64{10, 12, 11, 13, 12},
				RecentMedians:         []float64{70, 75, 80},
				RecentSampleCounts:    []int{3, 3, 3},
				ComparablePeersStable: 2,
			}},
		})
		if got, ok := hasFinding(fWithCtrl, "peer_rtt_high"); !ok || got.Confidence != "high" {
			t.Fatalf("rule 7 peer_rtt_high (with controls) failed: %+v", fWithCtrl)
		}
		fNoCtrl := EvaluateRootCauses(RootCauseInput{
			Now: baseNow, ObservationGeneration: 7,
			PeerRTTHigh: []PeerRTTHighEvidence{{
				PeerAlias: "alpha", Path: "direct", ObservationGeneration: 7,
				BaselineRTTs:          []float64{10, 12, 11, 13, 12},
				RecentMedians:         []float64{70, 75, 80},
				RecentSampleCounts:    []int{3, 3, 3},
				ComparablePeersStable: 0,
			}},
		})
		if got, ok := hasFinding(fNoCtrl, "peer_rtt_high"); !ok || got.Confidence != "medium" {
			t.Fatalf("rule 7 peer_rtt_high (no controls) failed: %+v", fNoCtrl)
		}

		// 8. node_key_expiring (7d / 3d / 1d / expired, independent!)
		for _, tc := range []struct {
			delta   time.Duration
			wantSev string
		}{
			{10 * 24 * time.Hour, ""},
			{5 * 24 * time.Hour, "info"},
			{48 * time.Hour, "warning"},
			{12 * time.Hour, "critical"},
			{-time.Hour, "critical"},
		} {
			exp := baseNow.Add(tc.delta)
			res := EvaluateRootCauses(RootCauseInput{Now: baseNow, KeyExpiryAt: &exp})
			got, ok := hasFinding(res, "node_key_expiring")
			if (tc.wantSev != "") != ok || (ok && got.Severity != tc.wantSev) {
				t.Fatalf("rule 8 key_expiring delta=%v got=%+v wantSev=%q", tc.delta, got, tc.wantSev)
			}
		}

		// 9. control_disconnected (Running + ControlConnected=false + fresh health; nil must NOT fire!)
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, BackendState: "Running", ControlConnected: Ptr(false), ControlObservation: freshEv,
		})
		if _, ok := hasFinding(f, "control_disconnected"); !ok {
			t.Fatalf("rule 9 control_disconnected failed: %+v", f)
		}
		fNeg = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, BackendState: "Running", ControlConnected: nil, ControlObservation: freshEv,
		})
		if _, ok := hasFinding(fNeg, "control_disconnected"); ok {
			t.Fatal("nil control_connected must not fire control_disconnected")
		}

		// 10. peer_service_refused (reachable peer + refused; timeout must NOT fire!)
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, PeerAlias: "alpha", PeerReachable: true, TargetPort: 8080,
			ProbeTCP: &wire.ProbeTCPResponse{Outcome: "refused", Code: Ptr("refused")},
		})
		if _, ok := hasFinding(f, "peer_service_refused"); !ok {
			t.Fatalf("rule 10 peer_service_refused failed: %+v", f)
		}
		fNeg = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, PeerAlias: "alpha", PeerReachable: true, TargetPort: 8080,
			ProbeTCP: &wire.ProbeTCPResponse{Outcome: "timeout", Code: Ptr("timeout")},
		})
		if _, ok := hasFinding(fNeg, "peer_service_refused"); ok {
			t.Fatal("timeout must not fire peer_service_refused")
		}

		// 11. tailnet_acl_reject (explicit match only)
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, ACLReject: &ACLRejectEvidence{ExplicitMatch: true, PeerAlias: "alpha", Port: 22, Source: "tsmp"},
		})
		if _, ok := hasFinding(f, "tailnet_acl_reject"); !ok {
			t.Fatalf("rule 11 tailnet_acl_reject failed: %+v", f)
		}

		// 12. hoopa_policy_denied (current generation only; stale generation must NOT fire!)
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, AuthGeneration: 9,
			PolicyDenial: &PolicyDenialEvidence{AuthGeneration: 9, Code: "peer_denied", PeerAlias: "alpha"},
		})
		if _, ok := hasFinding(f, "hoopa_policy_denied"); !ok {
			t.Fatalf("rule 12 hoopa_policy_denied failed: %+v", f)
		}
		fNeg = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, AuthGeneration: 9,
			PolicyDenial: &PolicyDenialEvidence{AuthGeneration: 8, Code: "peer_denied", PeerAlias: "alpha"},
		})
		if _, ok := hasFinding(fNeg, "hoopa_policy_denied"); ok {
			t.Fatal("stale-generation denial must not fire hoopa_policy_denied")
		}

		// 13. gate_target_unreachable
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow,
			GateFailures: []GateFailureEvidence{{
				LeaseID: "lease-1", GateName: "web", State: "open", ListenPort: 22001, AuthorizedSource: true, TargetFailures: 1,
			}},
		})
		if _, ok := hasFinding(f, "gate_target_unreachable"); !ok {
			t.Fatalf("rule 13 gate_target_unreachable failed: %+v", f)
		}

		// 14. plugin_identity_mismatch
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, PluginIdentityMismatch: true, PluginIdentityReason: "checksum_mismatch",
		})
		if got, ok := hasFinding(f, "plugin_identity_mismatch"); !ok || got.RecommendedAction != "hoopa deps check hoopa-ring --strict" {
			t.Fatalf("rule 14 plugin_identity_mismatch failed: %+v", f)
		}

		// 15. relay_unavailable (all 4 explicit causes fire; zero sessions without cause MUST NOT fire!)
		for _, cause := range []string{"bind_failed", "disabled_by_tailnet", "grant_denied", "udp_unreachable"} {
			res := EvaluateRootCauses(RootCauseInput{
				Now: baseNow, Relay: &RelayEvidence{Requested: true, Cause: cause, ActiveCount: Ptr(uint64(0))},
			})
			if got, ok := hasFinding(res, "relay_unavailable"); !ok || len(got.PossibleCauses) == 0 || got.PossibleCauses[0].Code != cause {
				t.Fatalf("rule 15 relay_unavailable cause=%s failed: %+v", cause, res)
			}
		}
		fNeg = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, Relay: &RelayEvidence{Requested: true, Cause: "", ActiveCount: Ptr(uint64(0))},
		})
		if _, ok := hasFinding(fNeg, "relay_unavailable"); ok {
			t.Fatal("zero relay sessions alone must not fire relay_unavailable")
		}
	})

	t.Run("derp_regions_slow_exact_boundaries", func(t *testing.T) {
		// Boundary 1: only 2 regions >=2x & >=+50ms -> MUST NOT fire.
		f := EvaluateRootCauses(RootCauseInput{
			Now: baseNow, ObservationGeneration: 3,
			DERPRegionSamples: []DERPRegionSlowSample{
				{RegionID: 1, ObservationGeneration: 3, BaselineSamples: 5, BaselineMS: 20, CurrentMS: 75, ObservedAt: baseNow},
				{RegionID: 2, ObservationGeneration: 3, BaselineSamples: 5, BaselineMS: 30, CurrentMS: 90, ObservedAt: baseNow},
			},
		})
		if _, ok := hasFinding(f, "derp_regions_slow"); ok {
			t.Fatal("2 regions must not trigger derp_regions_slow")
		}
		// Boundary 2: 3 regions >=2x, but 3rd region only +40ms (< +50ms) -> MUST NOT fire.
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, ObservationGeneration: 3,
			DERPRegionSamples: []DERPRegionSlowSample{
				{RegionID: 1, ObservationGeneration: 3, BaselineSamples: 5, BaselineMS: 20, CurrentMS: 75, ObservedAt: baseNow},
				{RegionID: 2, ObservationGeneration: 3, BaselineSamples: 5, BaselineMS: 30, CurrentMS: 90, ObservedAt: baseNow},
				{RegionID: 3, ObservationGeneration: 3, BaselineSamples: 5, BaselineMS: 10, CurrentMS: 50, ObservedAt: baseNow}, // +40ms < +50ms
			},
		})
		if _, ok := hasFinding(f, "derp_regions_slow"); ok {
			t.Fatal("region with < +50ms delta must not satisfy derp_regions_slow")
		}
		// Boundary 3: 3 regions >=+50ms, but 3rd region < 2x (100ms -> 180ms) -> MUST NOT fire.
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, ObservationGeneration: 3,
			DERPRegionSamples: []DERPRegionSlowSample{
				{RegionID: 1, ObservationGeneration: 3, BaselineSamples: 5, BaselineMS: 20, CurrentMS: 75, ObservedAt: baseNow},
				{RegionID: 2, ObservationGeneration: 3, BaselineSamples: 5, BaselineMS: 30, CurrentMS: 90, ObservedAt: baseNow},
				{RegionID: 3, ObservationGeneration: 3, BaselineSamples: 5, BaselineMS: 100, CurrentMS: 180, ObservedAt: baseNow},
			},
		})
		if _, ok := hasFinding(f, "derp_regions_slow"); ok {
			t.Fatal("region with < 2x baseline must not satisfy derp_regions_slow")
		}
		// Boundary 4: 3rd region has < 5 baseline samples -> MUST NOT fire.
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, ObservationGeneration: 3,
			DERPRegionSamples: []DERPRegionSlowSample{
				{RegionID: 1, ObservationGeneration: 3, BaselineSamples: 5, BaselineMS: 20, CurrentMS: 75, ObservedAt: baseNow},
				{RegionID: 2, ObservationGeneration: 3, BaselineSamples: 5, BaselineMS: 30, CurrentMS: 90, ObservedAt: baseNow},
				{RegionID: 3, ObservationGeneration: 3, BaselineSamples: 4, BaselineMS: 40, CurrentMS: 100, ObservedAt: baseNow},
			},
		})
		if _, ok := hasFinding(f, "derp_regions_slow"); ok {
			t.Fatal("region with < 5 baseline samples must not satisfy derp_regions_slow")
		}
		// Positive exact boundary: 3 regions at exact 2x and +50ms within 5 min -> FIRES!
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, ObservationGeneration: 3,
			DERPRegionSamples: []DERPRegionSlowSample{
				{RegionID: 1, ObservationGeneration: 3, BaselineSamples: 5, BaselineMS: 50, CurrentMS: 100, ObservedAt: baseNow.Add(-4 * time.Minute)},
				{RegionID: 2, ObservationGeneration: 3, BaselineSamples: 5, BaselineMS: 60, CurrentMS: 120, ObservedAt: baseNow.Add(-2 * time.Minute)},
				{RegionID: 3, ObservationGeneration: 3, BaselineSamples: 5, BaselineMS: 25, CurrentMS: 75, ObservedAt: baseNow},
			},
		})
		if _, ok := hasFinding(f, "derp_regions_slow"); !ok {
			t.Fatal("exact 3-region boundary failed to trigger derp_regions_slow")
		}
	})

	t.Run("cross_network_generation_negative_fixtures", func(t *testing.T) {
		// Mismatched observation_generation across cached (gen 3) and standalone (gen 4)
		// netchecks MUST NEVER combine to fire udp_restricted!
		f := EvaluateRootCauses(RootCauseInput{
			Now: baseNow, ObservationGeneration: 4,
			NetcheckReports: []wire.NetcheckResponse{
				{Source: "node", ObservationGeneration: 3, Freshness: "fresh", NAT: wire.NAT{UDP: Ptr(false)}, DERPRegions: []wire.DERPRegion{{ID: 1, LatencyMS: Ptr(20.0)}}},
				{Source: "standalone", ObservationGeneration: 4, Freshness: "fresh", NAT: wire.NAT{UDP: Ptr(false)}, DERPRegions: []wire.DERPRegion{{ID: 1, LatencyMS: Ptr(22.0)}}},
			},
		})
		if _, ok := hasFinding(f, "udp_restricted"); ok {
			t.Fatal("cross-generation netcheck reports must not fire udp_restricted")
		}
		// Mismatched observation_generation across 3 DERP regions MUST NEVER combine to fire derp_regions_slow!
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, ObservationGeneration: 4,
			DERPRegionSamples: []DERPRegionSlowSample{
				{RegionID: 1, ObservationGeneration: 3, BaselineSamples: 5, BaselineMS: 20, CurrentMS: 80, ObservedAt: baseNow},
				{RegionID: 2, ObservationGeneration: 4, BaselineSamples: 5, BaselineMS: 20, CurrentMS: 80, ObservedAt: baseNow},
				{RegionID: 3, ObservationGeneration: 4, BaselineSamples: 5, BaselineMS: 20, CurrentMS: 80, ObservedAt: baseNow},
			},
		})
		if _, ok := hasFinding(f, "derp_regions_slow"); ok {
			t.Fatal("cross-generation DERP samples must not fire derp_regions_slow")
		}
		// Cross-generation direct_to_derp & peer_rtt_high MUST NOT fire!
		f = EvaluateRootCauses(RootCauseInput{
			Now: baseNow, ObservationGeneration: 5,
			PathDegradations: []PathTransitionEvidence{{
				PeerAlias: "alpha", ObservationGeneration: 4,
				PreviousPath: "direct", CurrentPath: "derp", ConfirmedSamples: 3, ActiveTraffic: true,
			}},
			PeerRTTHigh: []PeerRTTHighEvidence{{
				PeerAlias: "alpha", Path: "direct", ObservationGeneration: 4,
				BaselineRTTs: []float64{10, 10, 10, 10, 10}, RecentMedians: []float64{90, 95, 100}, RecentSampleCounts: []int{3, 3, 3},
			}},
		})
		if _, ok := hasFinding(f, "direct_to_derp"); ok {
			t.Fatal("stale-generation path degradation must not fire direct_to_derp")
		}
		if _, ok := hasFinding(f, "peer_rtt_high"); ok {
			t.Fatal("stale-generation RTT must not fire peer_rtt_high")
		}
	})

	t.Run("route_diagnostic_evidence_verdicts_and_zero_payload_port_22", func(t *testing.T) {
		evOK := RingEvidence{Source: "local", Freshness: "fresh", Confidence: "high", Coverage: "complete"}
		activePerms := DiagnosticPermissionInput{
			Effective: wire.Capabilities{Outbound: true}, PluginReady: true,
		}
		// 1. Positive L6 transport verification on :22 with zero application payload -> inconclusive_no_app_probe
		rep := BuildRingDiagnosticReport(RingDiagnosticInput{
			Now: baseNow, Permissions: activePerms, PeerAlias: "alpha", TargetPort: 22, RouteName: "daily",
			RouteEvidence: &RouteDiagnosticEvidence{
				Route:                "daily",
				Ingress:              SignalVerdict{Status: "pass", Code: Ptr("connect_200"), Observation: evOK},
				ClientPath:           ClientPathVerdict{Status: "attributed", State: "ring", RouteRef: Ptr("daily"), CoreIdentityVerified: Ptr(true), BridgeHit: Ptr(true), Observation: evOK},
				InvalidPortSelfCheck: SignalVerdict{Status: "pass", Code: Ptr("proxy_refused"), Observation: evOK},
				TransportVerified:    Ptr(true),
				ApplicationVerified:  Ptr(false),
			},
		})
		if rep.RouteEvidence == nil || rep.RouteEvidence.ApplicationOutcome != "inconclusive_no_app_probe" {
			t.Fatalf("expected inconclusive_no_app_probe on zero-payload :22, got %+v", rep.RouteEvidence)
		}
		if rep.Layers[6].Level != "L6" || rep.Layers[6].Outcome != "pass" || *rep.Layers[6].Code != "l6_transport_verified" {
			t.Fatalf("unexpected L6 layer: %+v", rep.Layers[6])
		}

		// 2. client_path_unknown with typed ClientPathVerdict.Code
		repUnk := BuildRingDiagnosticReport(RingDiagnosticInput{
			Now: baseNow, Permissions: activePerms, PeerAlias: "alpha", TargetPort: 22, RouteName: "daily",
			RouteEvidence: &RouteDiagnosticEvidence{
				Route:                "daily",
				Ingress:              SignalVerdict{Status: "pass", Observation: evOK},
				ClientPath:           ClientPathVerdict{Status: "unknown", State: "client_path_unknown", Code: Ptr("l6_attribution_ambiguous"), Observation: evOK},
				InvalidPortSelfCheck: SignalVerdict{Status: "skipped", Observation: evOK},
			},
		})
		if repUnk.Layers[6].Outcome != "unknown" || repUnk.Layers[6].Code == nil || *repUnk.Layers[6].Code != "l6_attribution_ambiguous" {
			t.Fatalf("expected client_path_unknown with l6_attribution_ambiguous, got %+v", repUnk.Layers[6])
		}

		// 3. Bypass verdict emits route_bypass finding and fails L6!
		repBypass := BuildRingDiagnosticReport(RingDiagnosticInput{
			Now: baseNow, Permissions: activePerms, PeerAlias: "alpha", TargetPort: 22, RouteName: "daily",
			RouteEvidence: &RouteDiagnosticEvidence{
				Route:                "daily",
				Ingress:              SignalVerdict{Status: "pass", Observation: evOK},
				ClientPath:           ClientPathVerdict{Status: "mismatch", State: "bypass", Code: Ptr("route_bypass"), Observation: evOK},
				InvalidPortSelfCheck: SignalVerdict{Status: "fail", Code: Ptr("bypass_detected"), Observation: evOK},
			},
		})
		if repBypass.Layers[6].Outcome != "fail" {
			t.Fatalf("expected L6 fail on bypass, got %+v", repBypass.Layers[6])
		}
		if _, ok := hasFinding(repBypass.Findings, "route_bypass"); !ok {
			t.Fatalf("expected route_bypass finding on bypass verdict, got %+v", repBypass.Findings)
		}
	})

	t.Run("disallowed_security_states_yield_zero_active_probes", func(t *testing.T) {
		cases := []struct {
			name string
			in   DiagnosticPermissionInput
			code string
		}{
			{"stopped_000", DiagnosticPermissionInput{Effective: wire.Capabilities{}, PluginReady: true, ActiveProbesEnabled: true}, "capability_disabled"},
			{"lockdown", DiagnosticPermissionInput{Effective: wire.Capabilities{Outbound: true}, Lockdown: true, PluginReady: true, ActiveProbesEnabled: true}, "lockdown"},
			{"outside_schedule_manual_override", DiagnosticPermissionInput{Effective: wire.Capabilities{Outbound: true}, HasScheduleWindows: true, InScheduleWindow: false, PluginReady: true, ActiveProbesEnabled: true}, "window_closed"},
			{"clock_untrusted", DiagnosticPermissionInput{Effective: wire.Capabilities{Outbound: true}, ClockUntrusted: true, PluginReady: true, ActiveProbesEnabled: true}, "clock_untrusted"},
			{"inbound_only_010", DiagnosticPermissionInput{Effective: wire.Capabilities{Inbound: true}, PluginReady: true, ActiveProbesEnabled: true}, "capability_disabled"},
			{"relay_only_001", DiagnosticPermissionInput{Effective: wire.Capabilities{Relay: true}, PluginReady: true, ActiveProbesEnabled: true}, "capability_disabled"},
			{"inbound_relay_011", DiagnosticPermissionInput{Effective: wire.Capabilities{Inbound: true, Relay: true}, PluginReady: true, ActiveProbesEnabled: true}, "capability_disabled"},
		}
		for _, tc := range cases {
			p := EvaluateDiagnosticPermissions(tc.in)
			if p.ExplicitActive || p.BackgroundActive || p.DenyCode != tc.code {
				t.Fatalf("%s: got %+v, want denied(%s)", tc.name, p, tc.code)
			}
			// Verify BuildRingDiagnosticReport refuses L4/L5/L6 and produces nil Probe & RouteEvidence!
			rep := BuildRingDiagnosticReport(RingDiagnosticInput{
				Now: baseNow, Permissions: tc.in, PeerAlias: "alpha", TargetPort: 22, RouteName: "daily",
				Ping:          &wire.PingResponse{ObservationGeneration: 1},
				ProbeTCP:      &wire.ProbeTCPResponse{Outcome: "connected"},
				RouteEvidence: &RouteDiagnosticEvidence{Route: "daily"},
			})
			if rep.Probe != nil || rep.RouteEvidence != nil {
				t.Fatalf("%s leaked active probe output into report", tc.name)
			}
			for _, lvl := range []string{"L4", "L5", "L6"} {
				idx := slices.IndexFunc(rep.Layers, func(l DiagnosticLayer) bool { return l.Level == lvl })
				if idx < 0 || rep.Layers[idx].Status != "denied" || *rep.Layers[idx].Code != tc.code {
					t.Fatalf("%s layer %s = %+v, want denied(%s)", tc.name, lvl, rep.Layers[idx], tc.code)
				}
			}
		}

		// Allowed vectors (100, 110, 101, 111) enable explicit; background requires active_probes=true!
		for _, cap := range []wire.Capabilities{
			{Outbound: true},
			{Outbound: true, Inbound: true},
			{Outbound: true, Relay: true},
			{Outbound: true, Inbound: true, Relay: true},
		} {
			pNoBG := EvaluateDiagnosticPermissions(DiagnosticPermissionInput{Effective: cap, PluginReady: true, ActiveProbesEnabled: false})
			if !pNoBG.ExplicitActive || pNoBG.BackgroundActive {
				t.Fatalf("vector %+v no-bg: got %+v", cap, pNoBG)
			}
			pWithBG := EvaluateDiagnosticPermissions(DiagnosticPermissionInput{Effective: cap, PluginReady: true, ActiveProbesEnabled: true})
			if !pWithBG.ExplicitActive || !pWithBG.BackgroundActive {
				t.Fatalf("vector %+v with-bg: got %+v", cap, pWithBG)
			}
		}
	})

	t.Run("incident_tracker_warmup_debounce_flapping_and_recovery", func(t *testing.T) {
		tr := NewIncidentTracker(baseNow)
		inst := "inst-1"

		// 1. Cold-start warm-up (< 30s) suppresses alerts.
		if evs := tr.ObservePath("alpha", 1, "direct", nil, baseNow.Add(5*time.Second), inst, 1); len(evs) != 0 {
			t.Fatalf("warmup should emit 0 events, got %+v", evs)
		}
		if evs := tr.ObservePath("alpha", 1, "derp", Ptr(uint16(1)), baseNow.Add(15*time.Second), inst, 2); len(evs) != 0 {
			t.Fatalf("warmup degradation must be suppressed, got %+v", evs)
		}

		// 2. Post-warmup: establish direct baseline, then degrade to DERP with >=2 samples and >=30s dwell!
		t0 := baseNow.Add(40 * time.Second)
		tr.ObservePath("alpha", 1, "direct", nil, t0, inst, 3)
		if evs := tr.ObservePath("alpha", 1, "derp", Ptr(uint16(1)), t0.Add(5*time.Second), inst, 4); len(evs) != 0 {
			t.Fatalf("1st derp sample must not alert yet: %+v", evs)
		}
		if evs := tr.ObservePath("alpha", 1, "derp", Ptr(uint16(1)), t0.Add(20*time.Second), inst, 5); len(evs) != 0 {
			t.Fatalf("derp < 30s dwell must not alert yet: %+v", evs)
		}
		evs := tr.ObservePath("alpha", 1, "derp", Ptr(uint16(1)), t0.Add(36*time.Second), inst, 6)
		if len(evs) != 1 || evs[0].EventType != "ring_path_degraded" || evs[0].Transition != "opened" {
			t.Fatalf("expected debounced ring_path_degraded opened, got %+v", evs)
		}
		// Duplicate/coalesced observation emits 0 events.
		if evs := tr.ObservePath("alpha", 1, "derp", Ptr(uint16(1)), t0.Add(45*time.Second), inst, 7); len(evs) != 0 {
			t.Fatalf("coalesced duplicate should emit 0 events, got %+v", evs)
		}

		// 3. Recovery requires 2 consecutive fresh direct samples and emits ONCE!
		if evs := tr.ObservePath("alpha", 1, "direct", nil, t0.Add(50*time.Second), inst, 8); len(evs) != 0 {
			t.Fatalf("single recovery sample must not emit yet: %+v", evs)
		}
		evs = tr.ObservePath("alpha", 1, "direct", nil, t0.Add(55*time.Second), inst, 9)
		if len(evs) != 1 || evs[0].EventType != "ring_path_degraded" || evs[0].Transition != "recovered" {
			t.Fatalf("expected single recovery on 2nd direct sample, got %+v", evs)
		}
		if evs := tr.ObservePath("alpha", 1, "direct", nil, t0.Add(60*time.Second), inst, 10); len(evs) != 0 {
			t.Fatalf("recovery must emit at most once, got %+v", evs)
		}

		// 4. Flapping detection: > 3 stable switches within 5 min opens ring_path_flapping!
		tFlap := baseNow.Add(20 * time.Minute)
		tr.ObservePath("beta", 1, "direct", nil, tFlap, inst, 20)
		tr.ObservePath("beta", 1, "derp", Ptr(uint16(1)), tFlap.Add(10*time.Second), inst, 21) // switch 1
		tr.ObservePath("beta", 1, "direct", nil, tFlap.Add(20*time.Second), inst, 22)          // switch 2
		tr.ObservePath("beta", 1, "derp", Ptr(uint16(1)), tFlap.Add(30*time.Second), inst, 23) // switch 3
		evs = tr.ObservePath("beta", 1, "direct", nil, tFlap.Add(40*time.Second), inst, 24)    // switch 4 (> 3!)
		if len(evs) != 1 || evs[0].EventType != "ring_path_flapping" || evs[0].Transition != "opened" {
			t.Fatalf("4th switch in 5m must open ring_path_flapping, got %+v", evs)
		}

		// 5. Key expiry escalates only at threshold crossings (7d -> 3d -> 1d -> expired).
		exp6d := tFlap.Add(6 * 24 * time.Hour)
		if ev := tr.ObserveKeyExpiry(&exp6d, tFlap, inst, 30); ev == nil || ev.Transition != "opened" || ev.Severity != "info" {
			t.Fatalf("7d crossing got %+v", ev)
		}
		if ev := tr.ObserveKeyExpiry(&exp6d, tFlap.Add(time.Hour), inst, 31); ev != nil {
			t.Fatalf("same key tier must not re-alert: %+v", ev)
		}
		exp2d := tFlap.Add(48 * time.Hour)
		if ev := tr.ObserveKeyExpiry(&exp2d, tFlap.Add(2*time.Hour), inst, 32); ev == nil || ev.Transition != "escalated" || ev.Severity != "warning" {
			t.Fatalf("3d crossing got %+v", ev)
		}

		// 6. Gap resets pending unreachability streak and emits independent gap event.
		tr.ObservePeerReachability("gamma", 1, false, false, tFlap.Add(time.Minute), inst, 40)
		tr.ObservePeerReachability("gamma", 1, false, false, tFlap.Add(2*time.Minute), inst, 41)
		if gapEv := tr.ObserveGap(tFlap.Add(3*time.Minute), inst, 42, "buffer_overflow"); gapEv == nil || gapEv.EventType != "ring_observation_gap" {
			t.Fatalf("expected ring_observation_gap, got %+v", gapEv)
		}
		if ev := tr.ObservePeerReachability("gamma", 1, false, false, tFlap.Add(4*time.Minute), inst, 43); ev != nil {
			t.Fatalf("gap should have cleared pending unreachable streak, got %+v", ev)
		}

		// 7. JSON serialization sanity check: no untyped maps, exact strongly typed DTOs!
		warns, trunc := ProjectDegradationWarnings(EvaluateRootCauses(RootCauseInput{
			Now: baseNow, PluginIdentityMismatch: true, PluginIdentityReason: "checksum_mismatch",
		}), 16)
		if trunc || len(warns) != 1 {
			t.Fatalf("ProjectDegradationWarnings unexpected: len=%d trunc=%v", len(warns), trunc)
		}
		if _, err := json.Marshal(warns); err != nil {
			t.Fatalf("marshal DegradationWarning failed: %v", err)
		}
	})

	t.Run("incident_tracker_latency_control_relay_plugin_and_evidence_exports", func(t *testing.T) {
		tr := NewIncidentTracker(baseNow)
		inst := "inst-2"
		t0 := baseNow.Add(45 * time.Second) // post-warmup

		// 1. Latency baseline (>=5 samples on same path/gen) + 3 consecutive elevated 3-sample medians (>=2x and >=+50ms).
		// Warmup sample must not fire.
		if ev := tr.ObserveLatency("alpha", 1, "direct", 500, baseNow.Add(5*time.Second), inst, 1); ev != nil {
			t.Fatalf("warmup latency fired: %+v", ev)
		}
		// Establish baseline ~10ms on alpha and stable peer beta (for ComparablePeersStable).
		for i := range 5 {
			ts := t0.Add(time.Duration(i) * time.Second)
			if ev := tr.ObserveLatency("alpha", 1, "direct", 10.0+float64(i%2), ts, inst, uint64(10+i)); ev != nil {
				t.Fatalf("baseline sample %d fired: %+v", i, ev)
			}
			if ev := tr.ObserveLatency("beta", 1, "direct", 12.0, ts, inst, uint64(20+i)); ev != nil {
				t.Fatalf("beta baseline sample %d fired: %+v", i, ev)
			}
		}
		// Single spike must NOT fire.
		if ev := tr.ObserveLatency("alpha", 1, "direct", 120.0, t0.Add(10*time.Second), inst, 30); ev != nil {
			t.Fatalf("single spike fired: %+v", ev)
		}
		// Second elevated sample -> rolling 3-sample median is now elevated (streak 1), still must NOT fire.
		if ev := tr.ObserveLatency("alpha", 1, "direct", 125.0, t0.Add(12*time.Second), inst, 31); ev != nil {
			t.Fatalf("2nd elevated sample fired too early: %+v", ev)
		}
		// Third elevated sample -> streak 2, still must NOT fire.
		if ev := tr.ObserveLatency("alpha", 1, "direct", 130.0, t0.Add(14*time.Second), inst, 32); ev != nil {
			t.Fatalf("3rd elevated sample fired too early: %+v", ev)
		}
		// Fourth elevated sample -> 3rd consecutive elevated 3-sample median -> opens ring_latency_high!
		ev := tr.ObserveLatency("alpha", 1, "direct", 135.0, t0.Add(16*time.Second), inst, 33)
		if ev == nil || ev.EventType != "ring_latency_high" || ev.Transition != "opened" {
			t.Fatalf("expected ring_latency_high opened, got %+v", ev)
		}
		// PeerRTTHighEvidence export must populate ComparablePeersStable >= 1 and satisfy EvaluateRootCauses.
		rttEvs := tr.PeerRTTHighEvidence(1)
		if len(rttEvs) != 1 || rttEvs[0].PeerAlias != "alpha" || rttEvs[0].ComparablePeersStable < 1 {
			t.Fatalf("unexpected PeerRTTHighEvidence: %+v", rttEvs)
		}
		if f := EvaluateRootCauses(RootCauseInput{Now: t0.Add(17 * time.Second), ObservationGeneration: 1, PeerRTTHigh: rttEvs}); len(f) == 0 || f[0].Code != "peer_rtt_high" || f[0].Confidence != "high" {
			t.Fatalf("exported PeerRTTHighEvidence failed EvaluateRootCauses: %+v", f)
		}
		// Duplicate elevated sample coalesces (no second open).
		if dup := tr.ObserveLatency("alpha", 1, "direct", 140.0, t0.Add(18*time.Second), inst, 34); dup != nil {
			t.Fatalf("coalesced latency fired again: %+v", dup)
		}
		// Recovery after 2 consecutive normal 3-sample medians (needs 3 normal samples to clear rolling 3-median once, then 4th for 2nd normal median).
		var rec *IncidentEvent
		for i := range 5 {
			r := tr.ObserveLatency("alpha", 1, "direct", 11.0, t0.Add(time.Duration(20+i*2)*time.Second), inst, uint64(40+i))
			if r != nil {
				if rec != nil {
					t.Fatalf("latency recovered twice: %+v and %+v", rec, r)
				}
				rec = r
			}
		}
		if rec == nil || rec.EventType != "ring_latency_high" || rec.Transition != "recovered" {
			t.Fatalf("expected single ring_latency_high recovery, got %+v", rec)
		}

		// 2. ActivePathDegradations export feeds EvaluateRootCauses direct_to_derp!
		tr.ObservePath("alpha", 2, "direct", nil, t0.Add(time.Minute), inst, 50)
		tr.ObservePath("alpha", 2, "derp", Ptr(uint16(1)), t0.Add(65*time.Second), inst, 51)
		tr.ObservePath("alpha", 2, "derp", Ptr(uint16(1)), t0.Add(100*time.Second), inst, 52)
		pds := tr.ActivePathDegradations(t0.Add(101 * time.Second))
		if len(pds) != 1 || pds[0].PeerAlias != "alpha" || pds[0].CurrentPath != "derp" || pds[0].ConfirmedSamples < 2 {
			t.Fatalf("unexpected ActivePathDegradations: %+v", pds)
		}

		// 3. ObserveControlState: nil ignored; false + running opens ring_control_disconnected; 2x true recovers once.
		if ev := tr.ObserveControlState(nil, true, t0, inst, 60); ev != nil {
			t.Fatalf("nil control_connected fired: %+v", ev)
		}
		if ev := tr.ObserveControlState(Ptr(false), true, t0.Add(time.Second), inst, 61); ev == nil || ev.EventType != "ring_control_disconnected" || ev.Transition != "opened" {
			t.Fatalf("expected ring_control_disconnected opened, got %+v", ev)
		}
		if ev := tr.ObserveControlState(Ptr(false), true, t0.Add(2*time.Second), inst, 62); ev != nil {
			t.Fatalf("duplicate control disconnect fired: %+v", ev)
		}
		if ev := tr.ObserveControlState(Ptr(true), true, t0.Add(3*time.Second), inst, 63); ev != nil {
			t.Fatalf("single control recovery sample fired too early: %+v", ev)
		}
		if ev := tr.ObserveControlState(Ptr(true), true, t0.Add(4*time.Second), inst, 64); ev == nil || ev.EventType != "ring_control_disconnected" || ev.Transition != "recovered" {
			t.Fatalf("expected ring_control_disconnected recovered, got %+v", ev)
		}
		if ev := tr.ObserveControlState(Ptr(true), true, t0.Add(5*time.Second), inst, 65); ev != nil {
			t.Fatalf("duplicate control recovery fired: %+v", ev)
		}

		// 4. ObserveRelayState: empty cause never fires; explicit cause opens ring_relay_unavailable; 2x healthy recovers once.
		if ev := tr.ObserveRelayState(true, "", Ptr(uint64(0)), t0, inst, 70); ev != nil {
			t.Fatalf("empty relay cause fired: %+v", ev)
		}
		if ev := tr.ObserveRelayState(true, "udp_unreachable", Ptr(uint64(0)), t0.Add(time.Second), inst, 71); ev == nil || ev.EventType != "ring_relay_unavailable" || ev.Transition != "opened" {
			t.Fatalf("expected ring_relay_unavailable opened, got %+v", ev)
		}
		if ev := tr.ObserveRelayState(true, "", Ptr(uint64(1)), t0.Add(2*time.Second), inst, 72); ev != nil {
			t.Fatalf("single relay recovery sample fired too early: %+v", ev)
		}
		if ev := tr.ObserveRelayState(true, "", Ptr(uint64(1)), t0.Add(3*time.Second), inst, 73); ev == nil || ev.EventType != "ring_relay_unavailable" || ev.Transition != "recovered" {
			t.Fatalf("expected ring_relay_unavailable recovered, got %+v", ev)
		}

		// 5. ObservePluginFailure: fires immediately even without waiting, recovers after 2 healthy observations.
		if ev := tr.ObservePluginFailure(true, "aborted", baseNow.Add(time.Second), inst, 80); ev == nil || ev.EventType != "ring_plugin_failed" || ev.Transition != "opened" || ev.Severity != "critical" {
			t.Fatalf("expected ring_plugin_failed opened critical, got %+v", ev)
		}
		if ev := tr.ObservePluginFailure(false, "", t0.Add(time.Second), inst, 81); ev != nil {
			t.Fatalf("single plugin recovery sample fired too early: %+v", ev)
		}
		if ev := tr.ObservePluginFailure(false, "", t0.Add(2*time.Second), inst, 82); ev == nil || ev.EventType != "ring_plugin_failed" || ev.Transition != "recovered" {
			t.Fatalf("expected ring_plugin_failed recovered, got %+v", ev)
		}
	})
}
