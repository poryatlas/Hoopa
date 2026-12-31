package daemon

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDepsCheckHandler(t *testing.T) {
	s, _ := unitServer(t)
	t.Setenv("PATH", t.TempDir())
	for _, test := range []struct {
		query  string
		status int
		want   string
	}{
		{"", 200, `"ready":true`},
		{"?scenario=external", 200, `"ready":true`},
		{"?scenario=managed", 200, `"ready":false`},
		{"?scenario=gate", 400, "invalid_request"},
		{"?scenario=outbound", 400, "invalid_request"},
		{"?scenario=unknown", 400, "invalid_request"},
		{"?scenario=managed&scenario=external", 400, "invalid_request"},
		{"?unexpected=secret", 400, "invalid_request"},
	} {
		w := httptest.NewRecorder()
		s.handleDepsCheck(w, httptest.NewRequest(http.MethodGet, "/v1/deps/check"+test.query, nil))
		if w.Code != test.status || !strings.Contains(w.Body.String(), test.want) || strings.Contains(w.Body.String(), s.paths.Root) || strings.Contains(w.Body.String(), "secret") {
			t.Fatalf("%q: %d %s", test.query, w.Code, w.Body)
		}
	}
}
