package wire

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

type observationVectors struct {
	InstanceID         string `json:"instance_id"`
	PreviousInstanceID string `json:"previous_instance_id"`
	DiagnosticRunIDs   []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
		Valid bool   `json:"valid"`
	} `json:"diagnostic_run_ids"`
	Status []struct {
		Name             string `json:"name"`
		ControlConnected *bool  `json:"control_connected"`
		Body             string `json:"body"`
	} `json:"status"`
	Ping []struct {
		Name           string `json:"name"`
		Request        string `json:"request"`
		Response       string `json:"response"`
		ExpectStable   string `json:"expect_stable"`
		ExpectMixedGen bool   `json:"expect_mixed_gen"`
	} `json:"ping"`
	Netcheck []struct {
		Name     string `json:"name"`
		Request  string `json:"request"`
		Response string `json:"response"`
	} `json:"netcheck"`
	ProbeTCP []struct {
		Name     string `json:"name"`
		Request  string `json:"request"`
		Response string `json:"response"`
	} `json:"probe_tcp"`
	DiagnosticGrants struct {
		PolicyPassiveTrue      string `json:"policy_passive_true"`
		PolicyHashPassiveTrue  string `json:"policy_hash_passive_true"`
		PolicyPassiveFalse     string `json:"policy_passive_false"`
		PolicyHashPassiveFalse string `json:"policy_hash_passive_false"`
		Matrix                 []struct {
			Name           string `json:"name"`
			Outbound       bool   `json:"outbound"`
			Inbound        bool   `json:"inbound"`
			Relay          bool   `json:"relay"`
			Lockdown       bool   `json:"lockdown"`
			OutsideWindow  bool   `json:"outside_window"`
			ClockUntrusted bool   `json:"clock_untrusted"`
			ActiveProbes   bool   `json:"active_probes"`
			Explicit       bool   `json:"explicit"`
			Background     bool   `json:"background"`
		} `json:"matrix"`
	} `json:"diagnostic_grants"`
	WatchValid []struct {
		Name               string   `json:"name"`
		PreviousInstanceID string   `json:"previous_instance_id"`
		Frames             []string `json:"frames"`
	} `json:"watch_valid"`
	WatchInvalid []struct {
		Name  string `json:"name"`
		Frame string `json:"frame"`
	} `json:"watch_invalid"`
	WatchSequenceInvalid []struct {
		Name   string   `json:"name"`
		Frames []string `json:"frames"`
	} `json:"watch_sequence_invalid"`
	PathStates []struct {
		Name          string `json:"name"`
		Path          string `json:"path"`
		HomeDERPOnly  bool   `json:"home_derp_only"`
		ConfirmedDERP bool   `json:"confirmed_derp"`
	} `json:"path_states"`
	FindingsCatalog []struct {
		Code      string `json:"code"`
		ScopeKind string `json:"scope_kind"`
		Priority  int    `json:"priority"`
	} `json:"findings_catalog"`
	RedactionForbiddenKeys []string `json:"redaction_forbidden_keys"`
}

func checkStrictContract[T any](t *testing.T, body string) T {
	t.Helper()
	var value T
	if err := strict([]byte(body), &value); err != nil {
		t.Fatalf("strict decode %T failed: %v\nbody=%s", value, err, body)
	}
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal %T failed: %v", value, err)
	}
	if string(b) != body {
		t.Fatalf("contract bytes mismatch for %T:\ngot:  %s\nwant: %s", value, b, body)
	}
	return value
}

func TestGoldenObservation(t *testing.T) {
	v := golden[observationVectors](t, "observation")
	if decode(v.InstanceID, 16) == nil || decode(v.PreviousInstanceID, 16) == nil {
		t.Fatal("invalid instance IDs")
	}
	if len(v.Status) != 3 || len(v.Ping) != 3 || len(v.Netcheck) != 2 || len(v.ProbeTCP) != 6 ||
		len(v.WatchValid) != 4 || len(v.WatchInvalid) != 12 || len(v.WatchSequenceInvalid) != 2 ||
		len(v.PathStates) != 6 || len(v.FindingsCatalog) != 15 {
		t.Fatalf("unexpected observation fixture inventory")
	}

	// 1. diagnostic_run_id 32-char lowercase hex exception.
	for _, tc := range v.DiagnosticRunIDs {
		got := validProbe("explicit", tc.Value)
		if got != tc.Valid {
			t.Fatalf("diagnostic_run_id %s (%q) = %v, want %v", tc.Name, tc.Value, got, tc.Valid)
		}
	}

	// 2. Typed GET /v2/status including control_connected true/false/null.
	for _, tc := range v.Status {
		st := checkStrictContract[StatusResponse](t, tc.Body)
		if !reflect.DeepEqual(st.ControlConnected, tc.ControlConnected) {
			t.Fatalf("status %s control_connected = %v, want %v", tc.Name, st.ControlConnected, tc.ControlConnected)
		}
		if st.ObservationGeneration == 0 {
			t.Fatalf("status %s missing observation_generation", tc.Name)
		}
	}

	// 3. POST /v2/ping carrying collection-time observation_generation.
	for _, tc := range v.Ping {
		req := checkStrictContract[PingRequest](t, tc.Request)
		if !validProbe(req.Trigger, req.DiagnosticRunID) {
			t.Fatalf("ping %s invalid probe header/trigger", tc.Name)
		}
		resp := checkStrictContract[PingResponse](t, tc.Response)
		if resp.ObservationGeneration == 0 || resp.Baseline == nil || resp.Baseline.ObservationGeneration == 0 {
			t.Fatalf("ping %s missing observation_generation", tc.Name)
		}
		mixed := false
		for _, s := range resp.Samples {
			if s.ObservationGeneration == 0 {
				t.Fatalf("ping %s sample %d missing observation_generation", tc.Name, s.Index)
			}
			if s.ObservationGeneration != resp.ObservationGeneration {
				mixed = true
			}
		}
		if mixed != tc.ExpectMixedGen {
			t.Fatalf("ping %s mixed=%v want %v", tc.Name, mixed, tc.ExpectMixedGen)
		}
		if tc.ExpectStable == "" {
			if resp.StablePath != nil {
				t.Fatalf("ping %s expected null stable_path, got %q", tc.Name, *resp.StablePath)
			}
		} else if resp.StablePath == nil || *resp.StablePath != tc.ExpectStable {
			t.Fatalf("ping %s stable_path=%v want %q", tc.Name, resp.StablePath, tc.ExpectStable)
		}
	}

	// 4. POST /v2/netcheck cached and standalone with distinct send vs round-trip NAT fields.
	for _, tc := range v.Netcheck {
		req := checkStrictContract[NetcheckRequest](t, tc.Request)
		if req.Source == "standalone" && !validProbe(req.Trigger, "") {
			t.Fatalf("netcheck %s standalone requires valid trigger", tc.Name)
		}
		resp := checkStrictContract[NetcheckResponse](t, tc.Response)
		if resp.ObservationGeneration == 0 || len(resp.DERPRegions) == 0 {
			t.Fatalf("netcheck %s missing generation or regions", tc.Name)
		}
		if tc.Name == "standalone_udp_send_ok_but_roundtrip_false" {
			if resp.NAT.UDP == nil || *resp.NAT.UDP || resp.NAT.UDPSendOK == nil || !*resp.NAT.UDPSendOK {
				t.Fatalf("netcheck %s failed to distinguish udp vs udp_send_ok", tc.Name)
			}
		}
	}

	// 5. POST /v2/probe/tcp covering all 6 outcomes.
	seenOutcomes := make(map[string]bool)
	for _, tc := range v.ProbeTCP {
		req := checkStrictContract[ProbeTCPRequest](t, tc.Request)
		if !validProbe(req.Trigger, req.DiagnosticRunID) || req.Port == 0 {
			t.Fatalf("probe_tcp %s invalid request", tc.Name)
		}
		resp := checkStrictContract[ProbeTCPResponse](t, tc.Response)
		if resp.Outcome != tc.Name {
			t.Fatalf("probe_tcp %s outcome=%q", tc.Name, resp.Outcome)
		}
		if (resp.Outcome == "connected") != (resp.RTTMS != nil && resp.Code == nil) {
			t.Fatalf("probe_tcp %s inconsistent rtt/code", tc.Name)
		}
		seenOutcomes[resp.Outcome] = true
	}
	for _, want := range []string{"connected", "refused", "no_route", "timeout", "policy_denied", "netstack_unavailable"} {
		if !seenOutcomes[want] {
			t.Fatalf("probe_tcp missing outcome %s", want)
		}
	}

	// 6. DiagnosticGrant.passive propagation & policy hash sensitivity + permission matrix.
	pTrue := checkStrictContract[Policy](t, v.DiagnosticGrants.PolicyPassiveTrue)
	pFalse := checkStrictContract[Policy](t, v.DiagnosticGrants.PolicyPassiveFalse)
	hTrue, err := PolicyDigest(pTrue)
	if err != nil {
		t.Fatalf("PolicyDigest passive true: %v", err)
	}
	hFalse, err := PolicyDigest(pFalse)
	if err != nil {
		t.Fatalf("PolicyDigest passive false: %v", err)
	}
	if hTrue == hFalse || hTrue != v.DiagnosticGrants.PolicyHashPassiveTrue || hFalse != v.DiagnosticGrants.PolicyHashPassiveFalse || !pTrue.Diagnostics.Passive || pFalse.Diagnostics.Passive {
		t.Fatalf("DiagnosticGrant.passive hash mismatch: true=%s false=%s", hTrue, hFalse)
	}
	for _, row := range v.DiagnosticGrants.Matrix {
		explicit := !row.Lockdown && !row.OutsideWindow && !row.ClockUntrusted && row.Outbound
		background := explicit && row.ActiveProbes
		if explicit != row.Explicit || background != row.Background {
			t.Fatalf("permission matrix %s mismatch", row.Name)
		}
	}

	// 7. Private /v2/watch valid multi-frame & event sequences.
	seenKinds := make(map[string]bool)
	seenGateStates := make(map[string]bool)
	seenDirActions := make(map[string]bool)
	for _, seq := range v.WatchValid {
		t.Run("watch_valid/"+seq.Name, func(t *testing.T) {
			ws := WatchStream{instance: v.InstanceID, previous: seq.PreviousInstanceID}
			for i, line := range seq.Frames {
				if len(line) > MaxWatchLine {
					t.Fatalf("frame %d exceeds 64 KiB cap", i)
				}
				f, err := decodeFrame([]byte(line))
				if err != nil {
					t.Fatalf("frame %d decode failed: %v\n%s", i, err, line)
				}
				if !ws.accept(f) {
					t.Fatalf("frame %d (%s) rejected by WatchStream state machine", i, f.Type)
				}
				if f.Type == "event" {
					if f.Seq == nil || f.WatermarkSeq != nil {
						t.Fatalf("event frame %d seq/watermark invariant broken", i)
					}
					switch d := f.Data.(type) {
					case *PathTransition:
						seenKinds[d.Kind] = true
					case *ControlUpdate:
						seenKinds[d.Kind] = true
					case *RelayUpdate:
						seenKinds[d.Kind] = true
					case *GateUpdate:
						seenKinds[d.Kind] = true
						seenGateStates[d.State] = true
					case *PeerDirectoryUpdate:
						seenKinds[d.Kind] = true
						seenDirActions[d.Action] = true
					}
				} else if f.Seq != nil || f.WatermarkSeq == nil {
					t.Fatalf("non-event frame %d (%s) must omit seq and carry watermark_seq", i, f.Type)
				}
				for _, forbidden := range v.RedactionForbiddenKeys {
					if strings.Contains(line, `"`+forbidden+`"`) {
						t.Fatalf("forbidden secret key %q appeared in watch frame", forbidden)
					}
				}
			}
		})
	}
	for _, k := range []string{"path_transition", "control_update", "relay_update", "gate_update", "peer_directory_update"} {
		if !seenKinds[k] {
			t.Fatalf("watch_valid missing event kind %q", k)
		}
	}
	for _, s := range []string{"open", "closed", "expired"} {
		if !seenGateStates[s] {
			t.Fatalf("watch_valid missing gate_update state %q", s)
		}
	}
	if !seenDirActions["upsert"] || !seenDirActions["remove"] {
		t.Fatal("watch_valid missing peer_directory_update upsert/remove")
	}

	// 8. Private /v2/watch negative fixtures + >64 KiB oversized line rejection.
	for _, bad := range v.WatchInvalid {
		if _, err := decodeFrame([]byte(bad.Frame)); err == nil {
			t.Fatalf("watch_invalid %s was accepted", bad.Name)
		}
	}
	oversized := append([]byte(v.WatchValid[0].Frames[2]), bytes.Repeat([]byte{' '}, MaxWatchLine)...)
	if _, err := decodeFrame(oversized); err == nil {
		t.Fatal("accepted > 64 KiB watch frame")
	}

	// 9. Private /v2/watch sequence-level negative fixtures (chunk_index order, watermark mismatch).
	for _, badSeq := range v.WatchSequenceInvalid {
		ws := WatchStream{instance: v.InstanceID}
		rejected := false
		for _, line := range badSeq.Frames {
			f, err := decodeFrame([]byte(line))
			if err != nil || !ws.accept(f) {
				rejected = true
				break
			}
		}
		if !rejected {
			t.Fatalf("watch_sequence_invalid %s was not rejected", badSeq.Name)
		}
	}

	// 10. 6 path states & 15 findings catalog sanity.
	validPaths := []string{"direct", "peer_relay", "derp", "derp_likely", "idle", "unknown"}
	for _, ps := range v.PathStates {
		if !slices.Contains(validPaths, ps.Path) {
			t.Fatalf("invalid path state %q", ps.Path)
		}
		if ps.HomeDERPOnly && ps.Path != "unknown" {
			t.Fatalf("home DERP alone must yield unknown, got %q", ps.Path)
		}
	}
	seenCodes := make(map[string]bool)
	for _, fc := range v.FindingsCatalog {
		if fc.ScopeKind != "ring" && fc.ScopeKind != "ring_peer" {
			t.Fatalf("finding %s invalid scope_kind %q", fc.Code, fc.ScopeKind)
		}
		seenCodes[fc.Code] = true
	}
	if len(seenCodes) != 15 {
		t.Fatalf("expected 15 distinct findings, got %d", len(seenCodes))
	}
}

func TestPingTimeoutAndBudgetRetryAfter(t *testing.T) {
	if got := pingTimeout(5, 2000); got != 12*time.Second {
		t.Fatalf("pingTimeout(5, 2000) = %v, want 12s", got)
	}
	if got := pingTimeout(10, 2000); got != 20*time.Second {
		t.Fatalf("pingTimeout(10, 2000) = %v, want 20s cap", got)
	}
	if got := pingTimeout(1, 500); got != ordinaryTimeout {
		t.Fatalf("pingTimeout(1, 500) = %v, want %v", got, ordinaryTimeout)
	}

	d := testDirectory(t)
	ctl := listen(t, d.ControlPath())
	life := &testLifecycle{}
	boot := NewBootstrap([32]byte{9})
	done := fakeHello(t, ctl, *boot, false)
	c, err := Hello(t.Context(), testConfig(d, life), boot)
	done()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	done = serveOnce(t, ctl, func(conn *net.UnixConn, br *bufio.Reader) {
		req, err := http.ReadRequest(br)
		if err != nil {
			t.Error(err)
			return
		}
		h := req.Header
		a := attempt{req.Method, req.RequestURI, h.Get("Ring-Request-ID"), h.Get("Ring-Nonce"), 7, 1}
		raw, _ := json.Marshal(Envelope{
			Protocol: Protocol, RequestID: a.id, InstanceID: c.auth.instance, AuthGeneration: 7,
			OK: false, Error: &IPCError{Code: "budget_exhausted", Message: "budget_exhausted"},
		})
		headers := responseHeaders(&c.auth, a, 429, 1, raw)
		headers.Set("Retry-After", "17")
		reply(conn, 429, headers, raw)
	})
	_, err = c.Ping(t.Context(), 7, PingRequest{PeerRef: "n-peer-alpha", Method: "disco", Samples: 5, Trigger: "explicit"})
	done()
	var be *BudgetExhaustedError
	var ie *IPCError
	if !errors.As(err, &be) || be.RetryAfterMS != 17000 || !errors.As(err, &ie) || ie.Code != "budget_exhausted" {
		t.Fatalf("expected BudgetExhaustedError(17000ms), got %T %v", err, err)
	}
}
