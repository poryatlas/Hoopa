package ipc_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/observe"
)

func checkCanonicalJSON(t *testing.T, raw string, dst any) {
	t.Helper()
	if !ipc.ValidObject([]byte(raw)) {
		t.Fatalf("invalid JSON object: %s", raw)
	}
	if err := json.Unmarshal([]byte(raw), dst); err != nil {
		t.Fatalf("unmarshal %T failed: %v", dst, err)
	}
	re, err := json.Marshal(dst)
	if err != nil {
		t.Fatalf("marshal %T failed: %v", dst, err)
	}
	var wantObj, gotObj any
	if err := json.Unmarshal([]byte(raw), &wantObj); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(re, &gotObj); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(wantObj, gotObj) {
		t.Fatalf("semantic JSON drift for %T:\ngot:  %s\nwant: %s", dst, re, raw)
	}
}

func TestGoldenObservation(t *testing.T) {
	var v struct {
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
	loadVectors(t, "observation", &v)
	if len(v.Status) != 3 || len(v.Ping) != 3 || len(v.Netcheck) != 2 || len(v.ProbeTCP) != 6 ||
		len(v.WatchValid) != 4 || len(v.WatchInvalid) != 12 || len(v.WatchSequenceInvalid) != 2 ||
		len(v.PathStates) != 6 || len(v.FindingsCatalog) != 15 {
		t.Fatal("observation inventory mismatch")
	}

	// 1. diagnostic_run_id 32-char lowercase hex rule in plugin ipc.
	for _, tc := range v.DiagnosticRunIDs {
		if ipc.ValidDiagnosticRun(tc.Value) != tc.Valid {
			t.Fatalf("ValidDiagnosticRun(%q) = %v, want %v", tc.Value, !tc.Valid, tc.Valid)
		}
	}

	// 2. Typed GET /v2/status against ipc.Status.
	for _, tc := range v.Status {
		var st ipc.Status
		checkCanonicalJSON(t, tc.Body, &st)
		if !reflect.DeepEqual(st.Connected, tc.ControlConnected) {
			t.Fatalf("status %s control_connected mismatch", tc.Name)
		}
		if st.ObservationGeneration == 0 {
			t.Fatalf("status %s missing observation_generation", tc.Name)
		}
	}

	// 3. POST /v2/ping against observe.PingRequest / observe.PingResponse.
	for _, tc := range v.Ping {
		checkContractBytes[observe.PingRequest](t, tc.Request)
		resp := checkContractBytes[observe.PingResponse](t, tc.Response)
		if resp.ObservationGeneration == 0 || resp.Baseline == nil || resp.Baseline.ObservationGeneration == 0 {
			t.Fatalf("ping %s missing observation_generation", tc.Name)
		}
		if tc.ExpectStable == "" && resp.StablePath != nil {
			t.Fatalf("ping %s expected nil stable_path", tc.Name)
		}
		if tc.ExpectStable != "" && (resp.StablePath == nil || *resp.StablePath != tc.ExpectStable) {
			t.Fatalf("ping %s stable_path mismatch", tc.Name)
		}
	}

	// 4. POST /v2/netcheck against observe.NetcheckRequest / observe.NetcheckResponse.
	for _, tc := range v.Netcheck {
		checkContractBytes[observe.NetcheckRequest](t, tc.Request)
		resp := checkContractBytes[observe.NetcheckResponse](t, tc.Response)
		if resp.ObservationGeneration == 0 || len(resp.DERPRegions) == 0 {
			t.Fatalf("netcheck %s missing generation or regions", tc.Name)
		}
	}

	// 5. POST /v2/probe/tcp against observe.ProbeTCPRequest / observe.ProbeTCPResponse.
	for _, tc := range v.ProbeTCP {
		checkContractBytes[observe.ProbeTCPRequest](t, tc.Request)
		resp := checkContractBytes[observe.ProbeTCPResponse](t, tc.Response)
		if resp.Outcome != tc.Name {
			t.Fatalf("probe_tcp %s outcome=%q", tc.Name, resp.Outcome)
		}
	}

	// 6. DiagnosticGrant.passive propagation into ipc.PolicyHash.
	var pTrue, pFalse ipc.Policy
	checkCanonicalJSON(t, v.DiagnosticGrants.PolicyPassiveTrue, &pTrue)
	checkCanonicalJSON(t, v.DiagnosticGrants.PolicyPassiveFalse, &pFalse)
	hTrue, err := ipc.PolicyHash(&pTrue)
	if err != nil {
		t.Fatalf("PolicyHash passive true: %v", err)
	}
	hFalse, err := ipc.PolicyHash(&pFalse)
	if err != nil {
		t.Fatalf("PolicyHash passive false: %v", err)
	}
	if hTrue == hFalse || hTrue != v.DiagnosticGrants.PolicyHashPassiveTrue || hFalse != v.DiagnosticGrants.PolicyHashPassiveFalse || !pTrue.Diagnostics.Passive || pFalse.Diagnostics.Passive {
		t.Fatalf("DiagnosticGrant.passive hash mismatch: true=%s false=%s", hTrue, hFalse)
	}

	// 7. Private /v2/watch frames validated against observe.* exact contract types.
	type watchEnvelope struct {
		Type             string          `json:"type"`
		Seq              *uint64         `json:"seq,omitempty"`
		WatermarkSeq     *uint64         `json:"watermark_seq,omitempty"`
		InstanceID       string          `json:"instance_id"`
		AuthGeneration   uint64          `json:"auth_generation"`
		ObservedAtUnixMS uint64          `json:"observed_at_unix_ms"`
		Data             json.RawMessage `json:"data"`
	}
	strictDecodeEnvelope := func(raw string) (watchEnvelope, bool) {
		if len(raw) > 64<<10 || !ipc.ValidObject([]byte(raw)) {
			return watchEnvelope{}, false
		}
		var env watchEnvelope
		dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&env); err != nil {
			return watchEnvelope{}, false
		}
		if (env.Type == "event") != (env.Seq != nil) || (env.Seq == nil) != (env.WatermarkSeq != nil) {
			return watchEnvelope{}, false
		}
		switch env.Type {
		case "snapshot_begin":
			var b struct {
				Status     ipc.Status `json:"status"`
				PeerTotal  uint64     `json:"peer_total"`
				ChunkCount uint64     `json:"chunk_count"`
			}
			dec := json.NewDecoder(bytes.NewReader(env.Data))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&b); err != nil {
				return watchEnvelope{}, false
			}
		case "snapshot_peers":
			var p struct {
				ChunkIndex uint64                 `json:"chunk_index"`
				Peers      []observe.PeerSnapshot `json:"peers"`
			}
			dec := json.NewDecoder(bytes.NewReader(env.Data))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&p); err != nil {
				return watchEnvelope{}, false
			}
		case "snapshot_end":
			var e struct {
				PeerTotal uint64 `json:"peer_total"`
			}
			dec := json.NewDecoder(bytes.NewReader(env.Data))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&e); err != nil {
				return watchEnvelope{}, false
			}
		case "heartbeat":
			if string(bytes.TrimSpace(env.Data)) != "{}" {
				return watchEnvelope{}, false
			}
		case "gap":
			var g struct {
				MissingFrom        *uint64 `json:"missing_from,omitempty"`
				MissingTo          *uint64 `json:"missing_to,omitempty"`
				HeadSeq            uint64  `json:"head_seq"`
				Reason             string  `json:"reason"`
				PreviousInstanceID string  `json:"previous_instance_id,omitempty"`
			}
			dec := json.NewDecoder(bytes.NewReader(env.Data))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&g); err != nil || g.Reason == "" {
				return watchEnvelope{}, false
			}
		case "event":
			var fields map[string]json.RawMessage
			if json.Unmarshal(env.Data, &fields) != nil {
				return watchEnvelope{}, false
			}
			var kind string
			if json.Unmarshal(fields["kind"], &kind) != nil {
				return watchEnvelope{}, false
			}
			switch kind {
			case "path_transition":
				if _, ok := fields["last_handshake_unix_ms"]; !ok {
					return watchEnvelope{}, false
				}
				var d observe.PathTransition
				dec := json.NewDecoder(bytes.NewReader(env.Data))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&d); err != nil {
					return watchEnvelope{}, false
				}
			case "control_update":
				if _, ok := fields["control_connected"]; !ok {
					return watchEnvelope{}, false
				}
				var d observe.ControlUpdate
				dec := json.NewDecoder(bytes.NewReader(env.Data))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&d); err != nil {
					return watchEnvelope{}, false
				}
			case "relay_update":
				if _, ok := fields["active_count"]; !ok {
					return watchEnvelope{}, false
				}
				var d observe.RelayUpdate
				dec := json.NewDecoder(bytes.NewReader(env.Data))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&d); err != nil {
					return watchEnvelope{}, false
				}
			case "gate_update":
				var d observe.GateUpdate
				dec := json.NewDecoder(bytes.NewReader(env.Data))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&d); err != nil || (d.State != "open" && d.State != "closed" && d.State != "expired") {
					return watchEnvelope{}, false
				}
			case "peer_directory_update":
				var d observe.PeerDirectoryUpdate
				dec := json.NewDecoder(bytes.NewReader(env.Data))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&d); err != nil || (d.Action != "upsert" && d.Action != "remove") || (d.Action == "upsert") != (d.Peer != nil) {
					return watchEnvelope{}, false
				}
			default:
				return watchEnvelope{}, false
			}
		default:
			return watchEnvelope{}, false
		}
		return env, true
	}

	for _, seq := range v.WatchValid {
		for i, line := range seq.Frames {
			env, ok := strictDecodeEnvelope(line)
			if !ok || env.InstanceID != v.InstanceID {
				t.Fatalf("watch_valid %s frame %d rejected", seq.Name, i)
			}
			for _, forbidden := range v.RedactionForbiddenKeys {
				if strings.Contains(line, `"`+forbidden+`"`) {
					t.Fatalf("forbidden key %q in frame", forbidden)
				}
			}
		}
	}
	for _, bad := range v.WatchInvalid {
		if _, ok := strictDecodeEnvelope(bad.Frame); ok {
			t.Fatalf("watch_invalid %s accepted by plugin golden validator", bad.Name)
		}
	}
	// Oversized line > 64 KiB must be rejected.
	if _, ok := strictDecodeEnvelope(v.WatchValid[0].Frames[2] + strings.Repeat(" ", 64<<10)); ok {
		t.Fatal("accepted > 64 KiB watch frame")
	}
	// Sequence chunk_index out-of-order & watermark mismatch must be rejected.
	for _, badSeq := range v.WatchSequenceInvalid {
		var wm uint64
		var expectedChunk uint64
		var inSnap bool
		rejected := false
		for _, line := range badSeq.Frames {
			env, ok := strictDecodeEnvelope(line)
			if !ok {
				rejected = true
				break
			}
			switch env.Type {
			case "snapshot_begin":
				wm = *env.WatermarkSeq
				expectedChunk = 0
				inSnap = true
			case "snapshot_peers":
				var p struct {
					ChunkIndex uint64 `json:"chunk_index"`
				}
				_ = json.Unmarshal(env.Data, &p)
				if !inSnap || *env.WatermarkSeq != wm || p.ChunkIndex != expectedChunk {
					rejected = true
				}
				expectedChunk++
			case "snapshot_end":
				if !inSnap || *env.WatermarkSeq != wm {
					rejected = true
				}
				inSnap = false
			}
			if rejected {
				break
			}
		}
		if !rejected {
			t.Fatalf("watch_sequence_invalid %s not rejected", badSeq.Name)
		}
	}
}
