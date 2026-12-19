package doctor

import (
	"reflect"
	"testing"
	"time"
)

func TestV3DoctorReport(t *testing.T) {
	for _, tc := range []struct {
		name, mode, overall string
		outcome             Outcome
	}{
		{"empty", "inspect", "unknown", Complete},
		{"unbound_refresh", "inspect", "warn", Complete},
		{"one_failed", "inspect", "fail", Finding},
		{"named_failed", "inspect", "fail", RouteUnavailable},
		{"offline_external", "inspect", "unknown", Complete},
		{"tcp_timeout", "probe", "unknown", Finding},
		{"health_outage", "inspect", "warn", Complete},
		{"probe_only", "probe", "pass", Complete},
		{"region_missing", "probe", "warn", Complete},
		{"no_telemetry", "observe", "unknown", Finding},
		{"unique_path", "observe", "pass", Complete},
		{"pinned_conflict", "observe", "fail", Finding},
		{"baseline_failed", "self_check", "unknown", Finding},
		{"refused", "self_check", "pass", Complete},
		{"bypass", "self_check", "fail", Finding},
		{"deadline", "inspect", "unknown", Finding},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := NewRoute("a", "pinned")
			row.Availability = Result("pass", "available", "")
			row.Ingress = Result("pass", "reachable", "")
			row.NodeAvailability.Status = "healthy"
			row.Snapshot = &Snapshot{Membership: Result("pass", "matched", "")}
			report := Report{ObservedAt: time.Unix(10, 0).UTC(), Scope: "route", Mode: tc.mode}
			switch tc.name {
			case "empty", "unbound_refresh":
				report.Scope = "overview"
				if tc.name == "unbound_refresh" {
					report.Subscriptions = []SubscriptionHealth{{Name: "unused", RefreshHealth: RefreshHealth{Status: "refresh_failed"}}}
				}
			case "one_failed", "named_failed":
				if tc.name == "one_failed" {
					report.Scope = "overview"
				}
				row.Availability = Result("fail", "empty_rejected", "Apply a valid group")
				row.Ingress = Result("skipped", "route_unavailable", "")
			case "offline_external":
				row = NewRoute("a", "external")
				row.Availability = Result("pass", "declared", "")
				row.Ingress = Result("skipped", "offline", "")
			case "tcp_timeout", "deadline":
				row.Ingress = Result("unknown", "timeout", "Retry")
			case "health_outage":
				row.NodeAvailability.Status = "outage"
			case "probe_only", "region_missing":
				row.Probe = Probe{Result("pass", "observed", ""), Ptr("192.0.2.1"), Ptr("JP")}
				if tc.name == "region_missing" {
					row.Probe.Region = nil
					row.Probe.Check = Result("warn", "region_unknown", "Try another echo")
				}
			case "no_telemetry":
				row.ClientPath.Check = Result("unknown", "no_telemetry", "Start the daemon")
			case "unique_path":
				report.Advisories = []string{"resident_reuse_possible"}
				row.ClientPath = ClientPath{Result("pass", "correlated", ""), "verified", Ptr("proxied")}
			case "pinned_conflict":
				row.ClientPath.Check = Result("fail", "pinned_path_conflict", "Check routing")
			case "baseline_failed":
				row.SelfCheck = SelfCheck{Result("unknown", "baseline_failed", "Check adapter"), "inconclusive", "not_run"}
			case "refused":
				row.SelfCheck = SelfCheck{Result("pass", "proxy_refused", ""), "reply", "proxy_refused"}
			case "bypass":
				row.Snapshot.Subscriptions = []Subscription{{Name: "test", AgeReason: "cache_unavailable"}}
				row.SelfCheck = SelfCheck{Result("fail", "bypass_detected", "Check proxy settings"), "reply", "reply"}
			}
			if tc.name != "empty" && tc.name != "unbound_refresh" {
				report.Routes = []RouteReport{row}
			}
			got := report.Reduce()
			if got != tc.outcome || report.Overall != tc.overall {
				t.Fatalf("got %s/%s, want %s/%s", report.Overall, got, tc.overall, tc.outcome)
			}
			if len(report.Routes) > 0 && !reflect.DeepEqual(report.Routes[0].ClientPath, row.ClientPath) {
				t.Fatal("client evidence changed")
			}
			if report.Routes == nil || report.Subscriptions == nil || report.Advisories == nil {
				t.Fatal("nil report array")
			}
		})
	}
}

func TestV3DoctorReportOrdering(t *testing.T) {
	a, b := NewRoute("a", "external"), NewRoute("b", "external")
	a.Availability = Result("fail", "undeclared", "Remove stale route")
	b.Ingress = Result("unknown", "timeout", "Retry")
	r := Report{Mode: "inspect", Scope: "overview", Routes: []RouteReport{b, a}, Subscriptions: []SubscriptionHealth{{Name: "z"}, {Name: "a"}}}
	if r.Reduce() != Finding || r.Overall != "fail" || r.Routes[0].Name != "a" || r.Subscriptions[0].Name != "a" {
		t.Fatal(r)
	}
}
