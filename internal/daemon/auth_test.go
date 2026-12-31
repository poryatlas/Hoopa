package daemon

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

func testRingRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func TestUnitDaemonAuthAndStrictBodies(t *testing.T) {
	token, err := store.NewCoreSecret()
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{discovery: store.DaemonDiscovery{Token: token}}
	handler := server.handler()
	for _, tt := range []struct {
		method string
		path   string
		body   string
		auth   bool
		status int
	}{
		{http.MethodGet, "/v1/status", "", false, http.StatusUnauthorized},
		{http.MethodPost, "/v1/apply", "{}", false, http.StatusUnauthorized},
		{http.MethodGet, "/v1/status", "{}", true, http.StatusBadRequest},
		{http.MethodPost, "/v1/apply", `{"unknown":true}`, true, http.StatusBadRequest},
		{http.MethodPost, "/v1/apply", `{"dry_run":true,"dry_run":false}`, true, http.StatusBadRequest},
		{http.MethodPost, "/v1/daemon/stop", "{}" + strings.Repeat(" ", 1<<20), true, http.StatusBadRequest},
	} {
		req := httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body))
		if tt.auth {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		if out.Code != tt.status || out.Header().Get("Content-Type") != "application/json; charset=utf-8" {
			t.Fatalf("%s %s returned %d %s", tt.method, tt.path, out.Code, out.Body.String())
		}
	}
}

func TestControlAPIBindAndAuth(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:9393", "[::]:9393", "192.0.2.10:9393", "127.0.0.2:9393", "localhost:9393"} {
		if err := Run(t.Context(), store.Paths{}, Options{Listen: addr}); !errors.Is(err, store.ErrValidation) {
			t.Fatalf("accepted bind %q: %v", addr, err)
		}
	}
	s, _ := unitServer(t)
	state, err := store.InitializeRingState(s.state)
	if err != nil {
		t.Fatal(err)
	}
	state.Close()
	s.ring, err = ring.NewManager(s.paths, s.state, ring.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.ring.Shutdown(t.Context())
	token, err := store.NewCoreSecret()
	if err != nil {
		t.Fatal(err)
	}
	const listen = "127.0.0.1:9393"
	s.discovery = store.DaemonDiscovery{Listen: listen, Token: token}
	h := s.handler()
	auth := "Bearer " + token
	call := func(method, path, body, host, content string, credentials ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/v2/ring/"+path, strings.NewReader(body))
		r.Host = host
		for _, v := range credentials {
			r.Header.Add("Authorization", v)
		}
		if content != "" {
			r.Header.Set("Content-Type", content)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	check := func(w *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		var reply response
		if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil || w.Code != status || reply.SchemaVersion != "v2" || reply.OK != (status == 200) ||
			w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json; charset=utf-8" {
			t.Fatalf("expected %d %s, got %d %s", status, code, w.Code, w.Body.String())
		}
		if code != "" {
			_, exit := ringErrorStatus(code, false)
			if reply.Error == nil || reply.Error.Code != code || reply.Error.Message == "" || reply.Error.Details == nil || reply.Error.ExitCode != exit || reply.Data != nil {
				t.Fatal(w.Body.String())
			}
		} else if reply.Error != nil || reply.Data == nil {
			t.Fatal(w.Body.String())
		}
	}
	for _, bad := range []string{"attacker.invalid:9393", "localhost:9393", "127.0.0.1:22", "0.0.0.0:9393", ""} {
		check(call("GET", "status", "", bad, "", auth), 400, "invalid_request")
	}
	for _, bad := range [][]string{nil, {"Bearer invalid"}, {auth, auth}, {"Basic " + token}} {
		check(call("GET", "status", "", listen, "", bad...), 401, "unauthorized")
	}
	for _, host := range []string{"[::1]:9393", listen} {
		s.discovery.Listen = host
		check(call("GET", "status", "", host, "", auth), 200, "")
	}
	check(call("GET", "status?force=true", "", listen, "", auth), 400, "invalid_request")
	check(call("GET", "status", "{}", listen, "", auth), 400, "invalid_request")
	check(call("POST", "down", `{"request_id":"x"}`, listen, "text/plain", auth), 400, "invalid_request")
	post := func(path, body string) *httptest.ResponseRecorder {
		return call("POST", path, body, listen, "application/json", auth)
	}
	for _, body := range []string{
		`{}`, `{"request_id":""}`, `{"request_id":"a"}`, `{"request_id":"` + strings.Repeat("A", 32) + `"}`,
		`{"request_id":"` + strings.Repeat("g", 32) + `"}`, `{"request_id":"` + strings.Repeat("a", 64) + `"}`,
		`{"request_id":"` + strings.Repeat("a", 32) + `","request_id":"` + strings.Repeat("b", 32) + `"}`,
		`{"request_id":"` + strings.Repeat("a", 32) + `","force":true}`,
		`{"request_id":"` + strings.Repeat("a", 31) + `\n"}`,
		`{"request_id":"☃"}`, `{"request_id":"` + strings.Repeat("x", 65) + `"}`,
		`{"request_id":"` + strings.Repeat("a", 32) + `","expected_auth_generation":18446744073709551616}`,
		`{"request_id":"` + strings.Repeat("a", 32) + `"}{}`,
		`{"request_id":"` + strings.Repeat("a", 32) + `"}` + strings.Repeat(" ", 64<<10),
	} {
		check(post("down", body), 400, "invalid_request")
	}
	idUpMissingGen := testRingRequestID()
	idUpBadGen := testRingRequestID()
	idLockdown := testRingRequestID()
	idStaleUnlock := testRingRequestID()
	idUnlock := testRingRequestID()
	idModeZero := testRingRequestID()
	idDownOK := testRingRequestID()
	check(post("up", `{"request_id":"`+idUpMissingGen+`"}`), 400, "invalid_request")
	check(post("up", `{"request_id":"`+idUpBadGen+`","expected_auth_generation":18446744073709551615}`), 409, "auth_generation_conflict")
	first := post("lockdown", `{"request_id":"`+idLockdown+`","expected_auth_generation":999}`)
	check(first, 200, "")
	retry := post("lockdown", `{ "expected_auth_generation":999,"request_id":"`+idLockdown+`" }`)
	if first.Body.String() != retry.Body.String() || s.ring.Snapshot().AuthGeneration != 1 {
		t.Fatal("replay repeated lockdown")
	}
	check(post("lockdown", `{"request_id":"`+idLockdown+`","expected_auth_generation":998}`), 409, "request_id_conflict")
	check(post("down", `{"request_id":"`+idLockdown+`","expected_auth_generation":999}`), 409, "request_id_conflict")
	check(post("unlock", `{"request_id":"`+idStaleUnlock+`","expected_auth_generation":0}`), 409, "auth_generation_conflict")
	unlock := `{"request_id":"` + idUnlock + `","expected_auth_generation":1}`
	var wg sync.WaitGroup
	replies := make([]*httptest.ResponseRecorder, 12)
	for i := range replies {
		wg.Go(func() { replies[i] = post("unlock", unlock) })
	}
	wg.Wait()
	for _, w := range replies {
		check(w, 200, "")
		if w.Body.String() != replies[0].Body.String() {
			t.Fatal("concurrent replay diverged")
		}
	}
	if s.ring.Snapshot().AuthGeneration != 2 {
		t.Fatal("duplicate unlock executed")
	}
	check(call("PUT", "mode", `{"request_id":"`+idModeZero+`","mode":"stopped","expected_auth_generation":0}`, listen, "application/json", auth), 200, "")
	check(post("down", `{"request_id":"`+idDownOK+`"}`), 200, "")
}

func TestRingErrorCodeMapping(t *testing.T) {
	s, _ := unitServer(t)
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
		wantExit   int
	}{
		{"err_generation", ring.ErrGeneration, 409, "auth_generation_conflict", 6},
		{"ipc_generation_mismatch", &wire.IPCError{Code: "generation_mismatch"}, 409, "auth_generation_conflict", 6},
		{"ipc_plugin_not_ready", &wire.IPCError{Code: "plugin_not_ready"}, 503, "netstack_unavailable", 6},
		{"err_deadline_expired", ring.ErrDeadlineExpired, 504, "operation_timeout", 1},
		{"ipc_request_expired", &wire.IPCError{Code: "request_expired"}, 504, "operation_timeout", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := s.ringErrorResponse(ringCommand{}, tc.err)
			var reply response
			if err := json.Unmarshal(resp.body, &reply); err != nil {
				t.Fatalf("invalid json: %v", err)
			}
			if resp.status != tc.wantStatus || reply.Error == nil || reply.Error.Code != tc.wantCode || reply.Error.ExitCode != tc.wantExit {
				t.Fatalf("got status=%d err=%+v, want status=%d code=%s exit=%d",
					resp.status, reply.Error, tc.wantStatus, tc.wantCode, tc.wantExit)
			}
		})
	}
}

func TestControlAPIBindAndAuthRetryWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache ringRequestCache
		calls := 0
		run := func() jsonResponse {
			calls++
			time.Sleep(3 * time.Second)
			return ringSuccess(map[string]string{"operation_id": "op", "auth_url": "one-time"})
		}
		request := func() jsonResponse { return cache.do(t.Context(), "login", [32]byte{1}, true, run) }
		if first := request(); !strings.Contains(string(first.body), "one-time") {
			t.Fatal("missing initial login result")
		}
		time.Sleep(time.Minute - time.Millisecond)
		replay := request()
		if calls != 1 || strings.Contains(string(replay.body), "one-time") || !strings.Contains(string(replay.body), "operation_id") {
			t.Fatal("incorrect login replay")
		}
		time.Sleep(time.Millisecond)
		request()
		if calls != 2 {
			t.Fatal("expired receipt retained")
		}
	})
}

func TestRingLoginOperationScope(t *testing.T) {
	for _, tc := range []struct {
		fields string
		want   bool
	}{
		{`"expected_auth_generation":1`, true},
		{`"confirm_tailnet":"tn","operation_id":"op"`, true},
		{`"cancel":true,"operation_id":"op"`, true},
		{`"operation_id":"op"`, false},
		{`"cancel":true`, false},
		{`"cancel":true,"confirm_tailnet":"tn","operation_id":"op"`, false},
		{`"confirm_tailnet":"tn","operation_id":""`, false},
		{`"confirm_tailnet":"tn","operation_id":"op","auth_key":"fake"`, false},
	} {
		body := `{"request_id":"` + testRingRequestID() + `",` + tc.fields + `}`
		r := httptest.NewRequest(http.MethodPost, "/v2/ring/login", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		_, _, ok := parseRingCommand(r, "POST login", ringRoutes["POST login"])
		if ok != tc.want {
			t.Errorf("fields %s: got %v", tc.fields, ok)
		}
	}
}
