package daemon

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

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
