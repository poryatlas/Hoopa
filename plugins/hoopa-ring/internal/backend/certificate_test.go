package backend

import (
	"slices"
	"testing"

	"tailscale.com/ipn/ipnstate"
)

func TestIdentityEligibleName(t *testing.T) {
	for _, tc := range []struct {
		name, domain string
		magic, want  bool
	}{
		{"App.Fixture.ts.net.", "app.fixture.ts.net", true, true},
		{"app.fixture.ts.net", "APP.fixture.ts.NET.", true, true},
		{"app.fixture.ts.net", "app.fixture.ts.net", false, false},
		{"app.fixture.ts.net..", "app.fixture.ts.net", true, false},
		{"app.fixture.ts.net", "app.fixture.ts.net..", true, false},
		{"app.other.ts.net", "app.other.ts.net", true, false},
		{"appfixture.ts.net", "appfixture.ts.net", true, false},
		{"app.fixture.ts.net", "*.fixture.ts.net", true, false},
		{"app.fixture.ts.net", "other.fixture.ts.net", true, false},
		{"app", "app", true, false},
		{"127.0.0.1", "127.0.0.1", true, false},
	} {
		st := new(ipnstate.Status)
		runningLoginStatus(st)
		st.Self.DNSName = tc.name
		st.CurrentTailnet.MagicDNSEnabled = tc.magic
		st.CertDomains = []string{"*.fixture.ts.net", tc.domain, tc.domain}
		id := runningIdentity(st)
		if id.IdentityObservedAtUnixMS == 0 || tc.want && !slices.Equal(id.CertDomains, []string{"app.fixture.ts.net"}) || !tc.want && len(id.CertDomains) != 0 {
			t.Errorf("%q %q magic=%t incorrect eligibility", tc.name, tc.domain, tc.magic)
		}
		lab := &Server{LabMode: true}
		lab.setRunning(id)
		if len(lab.Identity().CertDomains) != 0 {
			t.Fatal("lab can request public certificate")
		}
	}
}
