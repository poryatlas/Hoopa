package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/store"
)

func localReadiness(v store.RouteReadiness) string {
	return fmt.Sprintf("local=%s (%s) listener=%s dependency=%s auth=%s outbound=%s eligible=%d/%d", v.State, v.Reason, v.Listener, v.Dependency, v.Authentication, v.Outbound, v.Eligible, v.Candidates)
}

func readinessLines(rows map[string]store.RouteReadiness) string {
	var out strings.Builder
	names := make([]string, 0, len(rows))
	for name := range rows {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(&out, "\n  %s %s", store.RedactIdentifier(name), localReadiness(rows[name]))
	}
	return out.String()
}

// Keep the success envelope for committed publications. The optional exit
// status is a separate postcondition and must never imply rollback.
func requireReady(rows map[string]store.RouteReadiness, only string) error {
	if only != "" {
		if rows[only].State != "ready" {
			return reportedExit(ExitRouteUnavailable)
		}
		return nil
	}
	if len(rows) == 0 {
		return reportedExit(ExitRouteUnavailable)
	}
	for _, row := range rows {
		if row.State != "ready" {
			return reportedExit(ExitRouteUnavailable)
		}
	}
	return nil
}

func printNotifyHealth(w io.Writer, h *notify.Health) {
	if h == nil {
		return
	}
	if h.DeliveryKnown {
		fmt.Fprintf(w, "Notifications %s (pending=%d retrying=%d failed=%d)\n", h.State, h.Pending, h.Retrying, h.Failed)
	} else {
		fmt.Fprintf(w, "Notifications %s (delivery counts unknown)\n", h.State)
	}
	if h.State == "config_error" || h.Failed > 0 {
		fmt.Fprintln(w, "Check hoopa notify channels. After repair preview hoopa notify replay --dry-run.")
	}
}
