package daemon

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

// Doctor composes existing authenticated reads locally. An authenticated
// request must never acquire a server-side probe or process execution API.
func TestV3ContractControl(t *testing.T) {
	s := &Server{discovery: store.DaemonDiscovery{Token: strings.Repeat("a", 64)}}
	checked := map[string]bool{}
	check := func(method, path string) {
		key := method + " " + path
		if checked[key] {
			t.Fatal("duplicate endpoint", key)
		}
		checked[key] = true
		crV2CheckAuth(t, s, method, path)
	}
	for _, e := range crV2Routes {
		check(e.method, e.path)
	}
	for _, e := range crV2NewRoutes {
		check(e.method, e.path)
	}
	if len(checked) != 26 {
		t.Fatal("unexpected authenticated surface", len(checked))
	}
	for _, path := range []string{"/v1/doctor", "/v1/doctor/probe", "/v1/doctor/observe", "/v1/doctor/self-check", "/v1/run"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			rec := crV2Request(t, s, method, path, "", "Bearer "+s.discovery.Token)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s %s: %d", method, path, rec.Code)
			}
		}
	}
	for _, addr := range []string{"0.0.0.0:17890", "[::]:17890", "192.0.2.1:17890", "[2001:db8::1]:17890"} {
		paths, err := store.ResolvePaths(t.TempDir())
		us1Must(t, err)
		if err = Run(t.Context(), paths, Options{Listen: addr}); !errors.Is(err, store.ErrValidation) {
			t.Errorf("unsafe bind %s: %v", addr, err)
		}
	}
}
