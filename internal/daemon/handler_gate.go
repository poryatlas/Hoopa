package daemon

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/poryatlas/hoopa/internal/store"
)

func isRetiredGateOrTailscalePath(path string) bool {
	for _, prefix := range []string{"/v2/gate", "/v2/tailscale", "/v1/gate", "/v1/tailscale"} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

func retiredMigrationFailure() jsonResponse {
	status, exit := ringErrorStatus("migration_required", true)
	reply := response{
		SchemaVersion: "v2",
		Error: &store.ErrorInfo{
			Code:     "migration_required",
			Message:  "Legacy Tailscale and Gate API endpoints are retired in Hoopa v1.0; migrate to Hoopa Ring",
			ExitCode: exit,
			Details: map[string]any{
				"hint": "Run 'hoopa ring migrate --dry-run' to inspect workspace migration status and switch to '/v2/ring/*' endpoints.",
			},
		},
	}
	body, _ := json.Marshal(reply)
	return jsonResponse{status: status, body: body}
}

func (s *Server) handleRetiredGateOrTailscale(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 || s.discovery.Token == "" || subtle.ConstantTimeCompare([]byte(auth[0]), []byte("Bearer "+s.discovery.Token)) != 1 {
		ringFailure("unauthorized").write(w)
		return
	}
	if s.discovery.Listen != "" {
		if _, err := store.ParseLoopbackAddrPort(r.Host); err != nil || r.Host != s.discovery.Listen || r.URL.RawPath != "" {
			ringFailure("invalid_request").write(w)
			return
		}
	}
	retiredMigrationFailure().write(w)
}
