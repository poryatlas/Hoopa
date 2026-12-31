package route

import (
	"fmt"
	"slices"
	"testing"
)

func TestRingRouteValidation(t *testing.T) {
	auto := Route{
		Name: "daily", Type: RuleRouted, ListenPort: 8123, Subscriptions: []string{"primary"}, Ring: "auto",
		RingDomains: []string{"*.Office.Internal.", "DB.Example.", "build.", "*.alpha.internal"},
	}
	names, err := auto.NormalizedRingDomains()
	if err != nil || !slices.Equal(names, []string{"build", "db.example", "*.alpha.internal", "*.office.internal"}) {
		t.Fatalf("domains %v %v", names, err)
	}
	for _, dup := range [][]string{
		{"DB.Example", "db.example"},
		{"build", "build."},
		{"*.office.internal", "*.OFFICE.INTERNAL."},
	} {
		r := auto
		r.RingDomains = dup
		if r.Validate() == nil {
			t.Errorf("accepted duplicate ring_domains %v", dup)
		}
	}
	pinned := Route{Name: "private", Type: Pinned, ListenPort: 8124, Target: "ring"}
	dispatcher := Route{Name: "dispatch", Type: RuleRouted, ListenPort: 8125, RuleMode: "rules", DefaultTarget: "ring", Ring: "off"}
	for _, r := range []Route{auto, pinned, dispatcher} {
		if err := r.Validate(); err != nil {
			t.Error(err)
		}
	}
	if !auto.RingSelectorEligible(1, false) || auto.RingSelectorEligible(0, false) || auto.RingSelectorEligible(1, true) || dispatcher.RingSelectorEligible(2, false) || pinned.RingSelectorEligible(1, false) {
		t.Fatal("incorrect Ring selector eligibility")
	}
	for _, d := range []string{
		"*", "*.", "*.*.a.b", "a.*.b", "ts.net", "ts.net.", "*.ts.net", "*.ts.net.", "*.sub.ts.net",
		"*.com", "*.org", "*.net", "*.io", "*.gov", "*.edu", "*.mil", "*.internal", "*.co.uk", "*.com.cn",
		"name..", "*.office.internal..", "a..b", "a b", "a:123", "1.2.3.4", "::1", "a/b", "x,y", "a_", "Ａ", "-name", "foo-", "",
		"localhost", "LOCALHOST.",
	} {
		r := auto
		r.RingDomains = []string{d}
		if r.Validate() == nil {
			t.Errorf("accepted %q", d)
		}
	}
	r := auto
	r.RingDomains = make([]string, 257)
	for i := range r.RingDomains {
		r.RingDomains[i] = fmt.Sprintf("h%d", i)
	}
	if r.Validate() == nil {
		t.Error("accepted over 256 domains")
	}
	for _, bad := range []Route{
		{Name: "external", Type: External, ProxyURL: "http://localhost:1080", Ring: "off"},
		{Name: "external", Type: External, ProxyURL: "http://localhost:1080", Target: "ring"},
		{Name: "plain", Type: Pinned, ListenPort: 9000, Subscriptions: []string{"s"}, Ring: "auto"},
		{Name: "bad", Type: RuleRouted, ListenPort: 9000, Subscriptions: []string{"s"}, Ring: "on"},
		{Name: "bad", Type: RuleRouted, ListenPort: 9000, Subscriptions: []string{"s"}, RingDomains: []string{"a"}},
		{Name: "bad", Type: RuleRouted, ListenPort: 9000, Subscriptions: []string{"s"}, Target: "ring"},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted invalid route %+v", bad)
		}
	}
	for _, mutate := range []func(*Route){
		func(r *Route) { r.Subscriptions = []string{"primary"} }, func(r *Route) { r.Ring = "off" }, func(r *Route) { r.RingDomains = []string{} }, func(r *Route) { r.Tiers = []Tier{{}} }, func(r *Route) { r.Tailscale = []string{"default"} }, func(r *Route) { r.Strategy = "select" }, func(r *Route) { r.StrategyOptions = &StrategyOptions{} }, func(r *Route) { r.Filter.Include = []string{"foo"} }, func(r *Route) { r.DefaultTarget = "ring" }, func(r *Route) { r.RuleMode = "rules" }, func(r *Route) { r.RuleSource = "primary" }, func(r *Route) { r.Target = "pool" },
	} {
		r := pinned
		mutate(&r)
		if r.Validate() == nil {
			t.Errorf("accepted mixed target %+v", r)
		}
	}
	for _, name := range []string{"ring", "hoopa-ring-default"} {
		r := auto
		r.Name = name
		if r.Validate() == nil {
			t.Errorf("reserved route %q", name)
		}
		r = auto
		r.Subscriptions = []string{name}
		if r.Validate() == nil {
			t.Errorf("reserved subscription %q", name)
		}
	}
}
