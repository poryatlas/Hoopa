package daemon

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/poryatlas/hoopa/internal/store"
)

func (s *Server) authorize(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values("Authorization")
		if len(values) != 1 ||
			!strings.HasPrefix(values[0], "Bearer ") ||
			subtle.ConstantTimeCompare([]byte(values[0][len("Bearer "):]), []byte(s.discovery.Token)) != 1 {
			writeError(w, store.ControlError("unauthorized", "A valid daemon bearer token is required", nil))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.ContentLength != 0 {
			writeError(w, store.ControlError("invalid_request", "This request does not accept a body", nil))
			return
		}
		next.ServeHTTP(w, r)
	})
}
