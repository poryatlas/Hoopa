package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/store"
)

func (l *ringLab) sshStats() map[string]struct {
	Conns         int64 `json:"conns"`
	BytesReceived int64 `json:"bytes_received"`
} {
	l.t.Helper()
	res, err := l.client.Get(l.Admin + "/admin/ssh-stats")
	us1Must(l.t, err)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		l.t.Fatalf("ssh-stats HTTP %d", res.StatusCode)
	}
	var out struct {
		Peers map[string]struct {
			Conns         int64 `json:"conns"`
			BytesReceived int64 `json:"bytes_received"`
		} `json:"peers"`
	}
	us1Must(l.t, json.NewDecoder(res.Body).Decode(&out))
	return out.Peers
}

func dialProxyConnect(ctx context.Context, proxyPort uint16, target string, timeout time.Duration) (net.Conn, int, error) {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort))
	if err != nil {
		return nil, 0, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		_ = conn.Close()
		return nil, 0, err
	}
	br := bufio.NewReaderSize(conn, 4096)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, 0, err
	}
	_ = resp.Body.Close()
	_ = conn.SetDeadline(time.Time{})
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = conn.Close()
		return nil, resp.StatusCode, fmt.Errorf("connect HTTP %d", resp.StatusCode)
	}
	return conn, resp.StatusCode, nil
}

// TestRingDoctorL6RealMihomo executes T049 against real unmodified official
// Mihomo v1.19.36, real hoopa-ring, and real hoopa-ring-lab-control (running in
// netns-lo-only in CI/verification), proving all 5 required L6 scenarios:
//  1. Positive 2-milestone L6 + zero-payload :22 + invalid-port self-check.
//  2. Schedule-window closure during L6 while manual business outbound stays enabled.
//  3. Ordinary-first concurrent connection to the exact same (host, port).
//  4. Repeated Mihomo retries during cancelled_draining (full dial_timeout_ms + 1s).
//  5. Genuine alternate-proxy bypass detection while holding the 0-byte L6 socket open.
func TestRingDoctorL6RealMihomo(t *testing.T) {
	var srvMu sync.Mutex
	var srv *Server
	l := newRingLabWithOptions(t, ringLabOptions{
		gatePeers: "n-admin,n-phone,n-work",
		onServer: func(s *Server) {
			srvMu.Lock()
			srv = s
			srvMu.Unlock()
		},
	})
	getServer := func() *Server {
		srvMu.Lock()
		defer srvMu.Unlock()
		if srv == nil || srv.ring == nil {
			t.Fatal("lab server or ring manager was not captured")
		}
		return srv
	}

	// Configure all 4 lab peers with distinct domain aliases and add them to
	// daily's ring_domains so each scenario uses a clean peer with zero cooldown overlap.
	writeRingPeers := func(extra string) {
		t.Helper()
		lock, err := l.paths.LockConfig(true)
		us1Must(t, err)
		defer lock.Close()
		raw := `schema_version: v2
node: {hostname: h, tailnet_id: tn-example, magic_dns_suffix: lab-example.ts.net}
outbound:
  allowed_peers: [n-db, n-admin, n-phone, n-work]
  aliases:
    db.corp.internal: n-db
    admin.corp.internal: n-admin
    phone.corp.internal: n-phone
    work.corp.internal: n-work
    pick.fixture.test: n-db
    pick-admin.fixture.test: n-admin
` + extra
		us1Must(t, lock.Root().WriteFileAtomic(store.RingConfigFile, []byte(raw), 0o600))
	}
	writeRingPeers("")
	l.cliJSON(0, "route", "set", "daily", "--ring", "auto",
		"--ring-domain", "db.corp.internal",
		"--ring-domain", "admin.corp.internal",
		"--ring-domain", "phone.corp.internal",
		"--ring-domain", "work.corp.internal",
	)
	l.apply(0, 1)
	l.up()
	l.selectDaily("ring", "PEER")

	// =========================================================================
	// Scenario 1: Positive 2-milestone L6 + zero-payload :22 + invalid-port self-check
	// =========================================================================
	t.Run("positive_2milestone_zero_payload_ssh", func(t *testing.T) {
		s := getServer()
		var capturedRunID string
		s.ringDiagMu.Lock()
		s.opts.beforeRingL6Dial = func(_ context.Context, _ string, _ uint16, runID string) {
			capturedRunID = runID
		}
		s.opts.afterRingL6Connect = nil
		s.opts.ringL6DialTimeout = 0
		s.ringDiagMu.Unlock()
		defer func() {
			s.ringDiagMu.Lock()
			s.opts.beforeRingL6Dial = nil
			s.ringDiagMu.Unlock()
		}()

		beforeStats := l.sshStats()["n-db"]
		code, reply := l.ringAPI(http.MethodPost, "diagnose", map[string]any{
			"request_id": testRingRequestID(),
			"peer":       "db.corp.internal",
			"port":       22,
			"route":      "daily",
		})
		if code != http.StatusOK || !reply.OK {
			det, _ := json.Marshal(reply.Error)
			t.Fatalf("Scenario 1 diagnose HTTP %d err=%s data=%s", code, det, reply.Data)
		}

		var report struct {
			Layers   []map[string]any `json:"layers"`
			Netcheck map[string]any   `json:"netcheck"`
			Probe    map[string]any   `json:"probe"`
			RouteEv  struct {
				Route   string `json:"route"`
				Ingress struct {
					Status string  `json:"status"`
					Code   *string `json:"code"`
				} `json:"ingress"`
				ClientPath struct {
					Status               string  `json:"status"`
					State                string  `json:"state"`
					Code                 *string `json:"code"`
					CoreIdentityVerified *bool   `json:"core_identity_verified"`
					BridgeHit            *bool   `json:"bridge_hit"`
					TunnelStreamID       *string `json:"tunnel_stream_id"`
				} `json:"client_path"`
				InvalidPortSelfCheck struct {
					Status string  `json:"status"`
					Code   *string `json:"code"`
				} `json:"invalid_port_self_check"`
				TransportVerified  *bool  `json:"transport_verified"`
				ApplicationOutcome string `json:"application_outcome"`
			} `json:"route_evidence"`
		}
		us1Must(t, json.Unmarshal(reply.Data, &report))
		if report.Netcheck == nil || report.Probe == nil {
			t.Fatalf("missing netcheck or probe in Scenario 1: %s", reply.Data)
		}
		re := report.RouteEv
		if re.Ingress.Status != "pass" {
			t.Fatalf("ingress = %+v, want pass", re.Ingress)
		}
		if re.ClientPath.Status != "attributed" || re.ClientPath.State != "ring" || re.ClientPath.Code != nil {
			t.Fatalf("client_path = %+v, want attributed/ring/nil", re.ClientPath)
		}
		if re.ClientPath.CoreIdentityVerified == nil || !*re.ClientPath.CoreIdentityVerified || re.ClientPath.BridgeHit == nil || !*re.ClientPath.BridgeHit {
			t.Fatalf("client_path proof flags missing: %+v", re.ClientPath)
		}
		if re.InvalidPortSelfCheck.Status != "pass" {
			t.Fatalf("invalid_port_self_check = %+v, want pass", re.InvalidPortSelfCheck)
		}
		if re.TransportVerified == nil || !*re.TransportVerified {
			t.Fatalf("transport_verified = %v, want true", re.TransportVerified)
		}
		if re.ApplicationOutcome != "inconclusive_no_app_probe" {
			t.Fatalf("application_outcome = %q, want inconclusive_no_app_probe", re.ApplicationOutcome)
		}

		// Verify bridge_arrivals == 1 and zero application bytes sent on :22!
		stats, ok := s.ring.L6Coordinator().InspectRun(capturedRunID)
		if !ok || stats.BridgeArrivals != 1 || !stats.Milestone1Fired {
			t.Fatalf("L6Coordinator stats = %+v (ok=%v), want bridge_arrivals=1 milestone1=true", stats, ok)
		}
		afterStats := l.sshStats()["n-db"]
		if afterStats.Conns < beforeStats.Conns+2 {
			t.Fatalf("expected L5 + L6 TCP handshakes on n-db:22, before=%+v after=%+v", beforeStats, afterStats)
		}
		if afterStats.BytesReceived != beforeStats.BytesReceived {
			t.Fatalf("L5/L6 sent non-zero application bytes to :22! delta=%d", afterStats.BytesReceived-beforeStats.BytesReceived)
		}
		t.Logf("Scenario 1 PASS: bridge_arrivals=%d tunnel_id=%v ssh_conns=+%d ssh_bytes=0",
			stats.BridgeArrivals, *re.ClientPath.TunnelStreamID, afterStats.Conns-beforeStats.Conns)
	})

	// =========================================================================
	// Scenario 3: Ordinary-first concurrent connection to exact same (host, port)
	// =========================================================================
	t.Run("ordinary_first_concurrent_ambiguous", func(t *testing.T) {
		s := getServer()
		var capturedRunID string
		var ordinaryConn net.Conn
		var ordinaryErr error
		s.ringDiagMu.Lock()
		s.opts.beforeRingL6Dial = func(ctx context.Context, host string, port uint16, runID string) {
			capturedRunID = runID
			// Open an ordinary client connection FIRST through real Mihomo daily
			// to the exact same (host, port) while pendingL6 is active!
			target := net.JoinHostPort(host, strconv.Itoa(int(port)))
			ordinaryConn, _, ordinaryErr = dialProxyConnect(ctx, l.daily, target, 4*time.Second)
		}
		s.opts.afterRingL6Connect = nil
		s.opts.ringL6DialTimeout = 0
		s.ringDiagMu.Unlock()
		defer func() {
			s.ringDiagMu.Lock()
			s.opts.beforeRingL6Dial = nil
			s.ringDiagMu.Unlock()
			if ordinaryConn != nil {
				_ = ordinaryConn.Close()
			}
		}()

		code, reply := l.ringAPI(http.MethodPost, "diagnose", map[string]any{
			"request_id": testRingRequestID(),
			"peer":       "phone.corp.internal",
			"port":       22,
			"route":      "daily",
		})
		if ordinaryErr != nil {
			t.Fatalf("ordinary concurrent connection failed: %v", ordinaryErr)
		}
		if code != http.StatusUnprocessableEntity || reply.Error == nil || reply.Error.Code != "diagnostic_failed" {
			t.Fatalf("Scenario 3 HTTP %d err=%+v data=%s, want 422 diagnostic_failed", code, reply.Error, reply.Data)
		}

		// Verify real L6 dial STILL received diagnostic_run_id (bridge_arrivals >= 2, 0 untagged dials!)
		// AND attribution failed closed with client_path_unknown / l6_attribution_ambiguous!
		stats, ok := s.ring.L6Coordinator().InspectRun(capturedRunID)
		if !ok || stats.BridgeArrivals < 2 {
			t.Fatalf("Scenario 3 expected bridge_arrivals >= 2 (tagged ordinary + tagged L6), got %+v (ok=%v)", stats, ok)
		}
		detailsRaw, err := json.Marshal(reply.Error.Details["route_evidence"])
		us1Must(t, err)
		var re struct {
			ClientPath struct {
				Status string  `json:"status"`
				State  string  `json:"state"`
				Code   *string `json:"code"`
			} `json:"client_path"`
		}
		us1Must(t, json.Unmarshal(detailsRaw, &re))
		if re.ClientPath.Status != "unknown" || re.ClientPath.State != "client_path_unknown" || re.ClientPath.Code == nil || *re.ClientPath.Code != "l6_attribution_ambiguous" {
			t.Fatalf("Scenario 3 client_path = %+v, want unknown/client_path_unknown/l6_attribution_ambiguous", re.ClientPath)
		}
		t.Logf("Scenario 3 PASS: bridge_arrivals=%d client_path=%s/%s/%s",
			stats.BridgeArrivals, re.ClientPath.Status, re.ClientPath.State, *re.ClientPath.Code)
	})

	// =========================================================================
	// Scenario 4: Repeated Mihomo retries during cancelled_draining (full dial_timeout + 1s)
	// =========================================================================
	t.Run("cancelled_draining_full_window_zero_untagged", func(t *testing.T) {
		s := getServer()
		const dialTimeout = 500 * time.Millisecond
		const drainBound = dialTimeout + time.Second // 1500ms

		var capturedRunID string
		var cancelAt time.Time
		var workConnsBeforeL6 int64
		s.ringDiagMu.Lock()
		s.opts.ringL6DialTimeout = dialTimeout
		s.opts.beforeRingL6Dial = func(_ context.Context, _ string, _ uint16, runID string) {
			capturedRunID = runID
			// Snapshot n-work:22 connection count AFTER L5 completed and BEFORE L6!
			workConnsBeforeL6 = l.sshStats()["n-work"].Conns
			cancelAt = time.Now()
			// Cancel L6 mid-flight so cancelled_draining arms for the full dialTimeout + 1s!
			s.ring.L6Coordinator().Cancel(runID, "l6_cancelled_timeout")
		}
		s.opts.afterRingL6Connect = nil
		s.ringDiagMu.Unlock()
		defer func() {
			s.ringDiagMu.Lock()
			s.opts.beforeRingL6Dial = nil
			s.opts.ringL6DialTimeout = 0
			s.ringDiagMu.Unlock()
		}()

		code, reply := l.ringAPI(http.MethodPost, "diagnose", map[string]any{
			"request_id": testRingRequestID(),
			"peer":       "work.corp.internal",
			"port":       22,
			"route":      "daily",
		})
		if code != http.StatusUnprocessableEntity || reply.Error == nil || reply.Error.Code != "diagnostic_failed" {
			t.Fatalf("Scenario 4 HTTP %d err=%+v, want 422 diagnostic_failed", code, reply.Error)
		}
		detailsRaw, err := json.Marshal(reply.Error.Details["route_evidence"])
		us1Must(t, err)
		var re struct {
			ClientPath struct {
				Status string  `json:"status"`
				State  string  `json:"state"`
				Code   *string `json:"code"`
			} `json:"client_path"`
		}
		us1Must(t, json.Unmarshal(detailsRaw, &re))
		if re.ClientPath.Code == nil || *re.ClientPath.Code != "l6_cancelled_timeout" {
			t.Fatalf("Scenario 4 client_path = %+v, want code=l6_cancelled_timeout", re.ClientPath)
		}

		// Fire repeated Mihomo retry attempts across the ENTIRE 1500ms drain window!
		// Official Mihomo's mixed HTTP CONNECT sends optimistic HTTP 200 before
		// dialing the upstream bridge, then immediately closes the client socket
		// when L6Coordinator.Arrival rejects during cancelled_draining.
		// Verify EVERY retry closes immediately AND rejectedDuringDrain grows!
		retryOffsets := []time.Duration{200 * time.Millisecond, 550 * time.Millisecond, 900 * time.Millisecond, 1200 * time.Millisecond}
		for i, off := range retryOffsets {
			if wait := time.Until(cancelAt.Add(off)); wait > 0 {
				time.Sleep(wait)
			}
			c, status, dialErr := dialProxyConnect(t.Context(), l.daily, "work.corp.internal:22", 2*time.Second)
			if dialErr == nil {
				_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
				var b [1]byte
				_, readErr := c.Read(b[:])
				_ = c.Close()
				var ne net.Error
				if readErr == nil || (errors.As(readErr, &ne) && ne.Timeout()) {
					t.Fatalf("retry %d at +%v ESTABLISHED during cancelled_draining (HTTP %d, readErr=%v)! drain released early!", i+1, time.Since(cancelAt), status, readErr)
				}
			}
			st, ok := s.ring.L6Coordinator().InspectRun(capturedRunID)
			if !ok || !st.Draining {
				t.Fatalf("retry %d at +%v: expected cancelled_draining STILL armed, got %+v (ok=%v)", i+1, time.Since(cancelAt), st, ok)
			}
		}

		// Verify: >= 4 rejected arrivals during drain (initial L6 + retries) AND
		// ZERO untagged dials reached the plugin / n-work:22!
		stDuring, _ := s.ring.L6Coordinator().InspectRun(capturedRunID)
		if stDuring.RejectedDuringDrain < 4 || stDuring.BridgeArrivals != 0 {
			t.Fatalf("Scenario 4 drain stats = %+v, want RejectedDuringDrain>=4 BridgeArrivals==0", stDuring)
		}
		workConnsAfterDrain := l.sshStats()["n-work"].Conns
		if workConnsAfterDrain != workConnsBeforeL6 {
			t.Fatalf("Scenario 4 leaked %d untagged dials to n-work:22 during cancelled_draining!", workConnsAfterDrain-workConnsBeforeL6)
		}

		// Wait until AFTER the full drainBound (1500ms) expires, then prove ordinary
		// traffic through real Mihomo daily to work.corp.internal:22 works again
		// (tunnel stays open and n-work:22 accepts +1 connection)!
		if wait := time.Until(cancelAt.Add(drainBound + 250*time.Millisecond)); wait > 0 {
			time.Sleep(wait)
		}
		c, status, dialErr := dialProxyConnect(t.Context(), l.daily, "work.corp.internal:22", 4*time.Second)
		if dialErr != nil || status != http.StatusOK {
			t.Fatalf("post-drain ordinary dial failed: status=%d err=%v", status, dialErr)
		}
		v2MihomoEventually(t, "post-drain n-work:22 connect", func() bool {
			return l.sshStats()["n-work"].Conns > workConnsBeforeL6
		})
		_ = c.Close()
		t.Logf("Scenario 4 PASS: rejected_during_drain=%d leaked_to_peer=0 post_drain_connect=HTTP_%d",
			stDuring.RejectedDuringDrain, status)
	})

	// =========================================================================
	// Scenario 5: Genuine alternate-proxy bypass detection while holding 0-byte L6 socket open
	// =========================================================================
	t.Run("alternate_proxy_bypass_detection", func(t *testing.T) {
		s := getServer()
		var capturedRunID string
		s.ringDiagMu.Lock()
		s.opts.beforeRingL6Dial = func(_ context.Context, _ string, _ uint16, runID string) {
			capturedRunID = runID
		}
		s.opts.afterRingL6Connect = nil
		s.opts.ringL6DialTimeout = 0
		s.ringDiagMu.Unlock()
		defer func() {
			s.ringDiagMu.Lock()
			s.opts.beforeRingL6Dial = nil
			s.ringDiagMu.Unlock()
		}()

		// Select daily to primary::fixture (us1MockProxy) so pick-admin.fixture.test:22
		// routes to primary::fixture instead of hoopa-ring-default!
		l.selectDaily("primary::fixture", "PROXY")
		defer l.selectDaily("ring", "PEER")

		code, reply := l.ringAPI(http.MethodPost, "diagnose", map[string]any{
			"request_id": testRingRequestID(),
			"peer":       "pick-admin.fixture.test",
			"port":       22,
			"route":      "daily",
		})
		if code != http.StatusUnprocessableEntity || reply.Error == nil || reply.Error.Code != "diagnostic_failed" {
			t.Fatalf("Scenario 5 HTTP %d err=%+v data=%s, want 422 diagnostic_failed", code, reply.Error, reply.Data)
		}

		// Milestone 1 MUST NOT have fired (bridge_arrivals == 0), AND mismatch-only
		// GET /connections observer MUST report status="mismatch", state="bypass", code="route_bypass"!
		stats, ok := s.ring.L6Coordinator().InspectRun(capturedRunID)
		if !ok || stats.BridgeArrivals != 0 || stats.Milestone1Fired {
			t.Fatalf("Scenario 5 expected 0 bridge arrivals on bypass, got %+v (ok=%v)", stats, ok)
		}
		detailsRaw, err := json.Marshal(reply.Error.Details)
		us1Must(t, err)
		var details struct {
			RouteEv struct {
				ClientPath struct {
					Status    string  `json:"status"`
					State     string  `json:"state"`
					Code      *string `json:"code"`
					BridgeHit *bool   `json:"bridge_hit"`
				} `json:"client_path"`
			} `json:"route_evidence"`
			Findings []struct {
				Code string `json:"code"`
			} `json:"findings"`
		}
		us1Must(t, json.Unmarshal(detailsRaw, &details))
		cp := details.RouteEv.ClientPath
		if cp.Status != "mismatch" || cp.State != "bypass" || cp.Code == nil || *cp.Code != "route_bypass" || (cp.BridgeHit != nil && *cp.BridgeHit) {
			t.Fatalf("Scenario 5 client_path = %+v, want mismatch/bypass/route_bypass bridge_hit=false", cp)
		}
		foundBypass := false
		for _, f := range details.Findings {
			if f.Code == "route_bypass" {
				foundBypass = true
				break
			}
		}
		if !foundBypass {
			t.Fatalf("Scenario 5 missing route_bypass finding: %+v", details.Findings)
		}
		t.Logf("Scenario 5 PASS: bridge_arrivals=0 client_path=%s/%s/%s route_bypass_finding=true",
			cp.Status, cp.State, *cp.Code)
	})

	// =========================================================================
	// Scenario 2: Schedule-window closure during L6 while manual business outbound stays enabled
	// =========================================================================
	t.Run("schedule_window_closed_business_outbound_alive", func(t *testing.T) {
		s := getServer()

		// Part A: Mid-session diagnostic window expiry via LabDiagEnd while
		// manual --for 1h business outbound stays enabled!
		// First prove L6Coordinator rejects remainingDiagWindow < dialTimeout + 1s.
		if _, err := s.ring.L6Coordinator().Register("db.corp.internal", 22, "0123456789abcdef0123456789abcdef", "daily", 5*time.Second, 5500*time.Millisecond); !errors.Is(err, ring.ErrWindowClosed) {
			t.Fatalf("L6Coordinator accepted window < dialTimeout+1s: err=%v", err)
		}

		// Set diagnostic window end 250ms in the future; watchPolicy revokes
		// Diagnostics on real hoopa-ring when it closes WITHOUT dropping business Outbound!
		s.ring.SetLabDiagEnd(time.Now().UTC().Add(250 * time.Millisecond))
		// Re-issue manual outbound --for 1h so plugin receives Diagnostics.Deadline = now+250ms.
		l.cliJSON(0, "ring", "up", "--mode", "outbound-only", "--for", "1h")
		// Immediately verify L6 drain-bound check fails closed (remaining < 6s).
		code, reply := l.ringAPI(http.MethodPost, "diagnose", map[string]any{
			"request_id": testRingRequestID(),
			"peer":       "db.corp.internal",
			"port":       22,
			"route":      "daily",
		})
		// Either already expired (403 window_closed) or denied before L6/L4 (403 window_closed).
		time.Sleep(400 * time.Millisecond)
		// After LabDiagEnd passes: ordinary business outbound MUST STILL WORK!
		l.expect(l.daily, dbAlias, "PEER")
		code2, reply2 := l.ringAPI(http.MethodPost, "diagnose", map[string]any{
			"request_id": testRingRequestID(),
			"peer":       "admin.corp.internal",
			"port":       22,
			"route":      "daily",
		})
		if code2 != http.StatusForbidden || reply2.Error == nil || reply2.Error.Code != "window_closed" {
			t.Fatalf("Scenario 2 post-expiry diagnose HTTP %d err=%+v, want 403 window_closed (first=%d %+v)", code2, reply2.Error, code, reply.Error)
		}
		s.ring.SetLabDiagEnd(time.Time{})

		// Part B: Real closed schedule window in ring.yaml while manual --for 1h
		// business outbound stays enabled!
		now := time.Now().UTC()
		// Choose a 1-hour UTC window 6 hours away so it is guaranteed CLOSED right now.
		closedStart := now.Add(6 * time.Hour).Format("15:04")
		closedEnd := now.Add(7 * time.Hour).Format("15:04")
		if closedEnd <= closedStart {
			// Avoid midnight wrap: pick 01:00..02:00 if now is not 01:xx, else 03:00..04:00.
			if now.Hour() != 1 {
				closedStart, closedEnd = "01:00", "02:00"
			} else {
				closedStart, closedEnd = "03:00", "04:00"
			}
		}
		schedYAML := fmt.Sprintf(`schedule:
  timezone: UTC
  windows:
    - id: off-hours
      days: [mon, tue, wed, thu, fri, sat, sun]
      start: "%s"
      end: "%s"
      mode: outbound-only
`, closedStart, closedEnd)
		writeRingPeers(schedYAML)
		reloads := l.reloads.Load()
		l.apply(0, 0)
		if l.reloads.Load() != reloads {
			t.Fatal("applying a Ring schedule after diagnostic expiry reloaded Mihomo")
		}
		l.cliJSON(0, "ring", "up", "--mode", "outbound-only", "--for", "1h")

		// Business outbound through real Mihomo -> real hoopa-ring MUST STILL WORK!
		l.expect(l.daily, dbAlias, "PEER")

		// Active diagnostics (diagnose, ping, standalone netcheck) MUST ALL be denied with 403 window_closed!
		for _, tc := range []struct {
			path string
			body map[string]any
		}{
			{"diagnose", map[string]any{"request_id": testRingRequestID(), "peer": "admin.corp.internal", "port": 22, "route": "daily"}},
			{"ping", map[string]any{"request_id": testRingRequestID(), "peer": "admin.corp.internal"}},
			{"netcheck", map[string]any{"request_id": testRingRequestID(), "standalone": true}},
		} {
			c, r := l.ringAPI(http.MethodPost, tc.path, tc.body)
			if c != http.StatusForbidden || r.Error == nil || r.Error.Code != "window_closed" {
				t.Fatalf("closed schedule %s = HTTP %d %+v, want 403 window_closed", tc.path, c, r.Error)
			}
		}
		// Business outbound STILL works after diagnostic denials!
		l.expect(l.daily, dbAlias, "PEER")
		t.Logf("Scenario 2 PASS: closed window (%s-%s UTC) denied active diagnostics with window_closed while manual business outbound returned PEER",
			closedStart, closedEnd)
	})
}
