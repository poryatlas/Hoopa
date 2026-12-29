package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/poryatlas/hoopa/internal/buildinfo"
	"github.com/poryatlas/hoopa/internal/deps"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/store"
)

const diagnosticsUsage = "hoopa diagnostics [--offline] [--json]"

// Never forward a raw status object. In particular, identifiers, subscription
// summaries, environment, paths, node names and logs do not belong here.
type supportSummary struct {
	CLI                buildinfo.Info  `json:"cli"`
	Daemon             *buildinfo.Info `json:"daemon,omitempty"`
	Dependencies       *deps.Report    `json:"dependencies,omitempty"`
	ServerDependencies *deps.Report    `json:"server_dependencies,omitempty"`
	VerifiedAt         *time.Time      `json:"verified_at,omitempty"`
	Readiness          map[string]int  `json:"readiness,omitempty"`
	Notify             *notify.Health  `json:"notify,omitempty"`
	CleanupPending     bool            `json:"cleanup_pending,omitempty"`
}

func (a App) diagnosticsCommand(inv Invocation, args []string) error {
	fs := commandFlags("diagnostics")
	offline := fs.Bool("offline", false, "skip local daemon")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return commandUsage("Invalid diagnostics options", diagnosticsUsage)
	}
	ctx, cancel := inv.v2CommandContext(12 * time.Second)
	defer cancel()
	summary := supportSummary{CLI: buildinfo.Current()}
	if local, err := deps.Check(ctx, inv.Paths, "auto"); err == nil {
		summary.Dependencies = &local
	}
	if !*offline {
		if client, err := a.openControlClient(inv.Paths); err == nil {
			if raw, err := client.call(ctx, http.MethodGet, "/v1/version", nil); err == nil {
				var version buildinfo.Info
				if json.Unmarshal(raw, &version) == nil {
					summary.Daemon = &version
				}
			}
			if raw, err := client.call(ctx, http.MethodGet, "/v1/deps/check", nil); err == nil {
				var server deps.Report
				if json.Unmarshal(raw, &server) == nil {
					summary.ServerDependencies = &server
				}
			}
			if raw, err := client.call(ctx, http.MethodGet, "/v1/status", nil); err == nil {
				summary.addStatus(raw)
			}
		}
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, summary)
	}
	fmt.Fprintf(inv.Stdout, "Hoopa %s revision=%s modified=%t %s %s\n", summary.CLI.Version, summary.CLI.Revision, summary.CLI.Modified, summary.CLI.Platform, summary.CLI.Go)
	if d := summary.Daemon; d != nil {
		fmt.Fprintf(inv.Stdout, "Daemon %s revision=%s modified=%t\n", d.Version, d.Revision, d.Modified)
	} else {
		fmt.Fprintln(inv.Stdout, "Daemon build unknown")
	}
	if d := summary.Dependencies; d != nil {
		printDepsReport(inv.Stdout, "CLI", *d)
	} else {
		fmt.Fprintln(inv.Stdout, "Dependency metadata unavailable")
	}
	if d := summary.ServerDependencies; d != nil {
		printDepsReport(inv.Stdout, "Daemon", *d)
	}
	if summary.VerifiedAt != nil {
		fmt.Fprintf(inv.Stdout, "Last verified publication %s\n", summary.VerifiedAt.Format(time.RFC3339))
	}
	if summary.Readiness != nil {
		fmt.Fprintf(inv.Stdout, "Local route readiness %v\n", summary.Readiness)
	}
	if summary.CleanupPending {
		fmt.Fprintln(inv.Stdout, "Gate cleanup requires attention")
	}
	printNotifyHealth(inv.Stdout, summary.Notify)
	return nil
}

func (s *supportSummary) addStatus(raw []byte) {
	var v struct {
		Verified *time.Time     `json:"verified_at"`
		Notify   *notify.Health `json:"notify"`
		Routes   []struct {
			Readiness store.RouteReadiness `json:"readiness"`
		} `json:"routes"`
		Tailscale statusTailscaleSummary `json:"tailscale"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return
	}
	s.VerifiedAt, s.Notify = v.Verified, v.Notify
	s.Readiness = map[string]int{}
	for _, row := range v.Routes {
		state := row.Readiness.State
		switch state {
		case "ready", "blocked", "partial":
		default:
			state = "unknown"
		}
		s.Readiness[state]++
	}
	for _, adv := range v.Tailscale.Advisories {
		if adv == "gate_cleanup_failed" || adv == "gate_cleanup_overdue" {
			s.CleanupPending = true
		}
	}
}
