package doctor

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

// ValidProbeURL permits cleartext only for an explicitly local fixture.
// Check delimiters in the raw input too, including empty queries/fragments.
func ValidProbeURL(raw string) bool {
	if strings.ContainsAny(raw, "?#") || store.ValidateFetchURL(raw) != nil {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || strings.Contains(u.Hostname(), "%") {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	addr, err := netip.ParseAddr(u.Hostname())
	return err == nil && addr.IsLoopback()
}

var (
	probeRegion  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
	errProbePeer = errors.New("unverified managed proxy peer")
)

// RunProbe returns evidence only for this GET. A failed ownership check also
// invalidates the managed route's eligibility, independently of the echo.
func RunProbe(ctx context.Context, b Binding, raw string, guard func(context.Context) bool) (Probe, bool) {
	changed := Probe{Check: Result("unknown", "publication_changed", "Retry after publication settles.")}
	timeout := Probe{Check: Result("unknown", "timeout", "Retry with a longer timeout.")}
	verified := ctx.Err() == nil && guard(ctx)
	if ctx.Err() != nil {
		return timeout, false
	}
	if !verified {
		return changed, false
	}
	p, mismatch := probeGET(ctx, b, raw)
	// Verify the publication even when the echo failed. Never attach an IP
	// collected from a different generation to this route.
	verified = ctx.Err() == nil && guard(ctx)
	if mismatch {
		return p, true
	}
	if ctx.Err() != nil {
		return timeout, false
	}
	if !verified {
		return changed, false
	}
	return p, false
}

func probeGET(ctx context.Context, b Binding, raw string) (Probe, bool) {
	failed := Probe{Check: Result("fail", "probe_failed", "Check the echo service and proxy settings.")}
	timeout := Probe{Check: Result("unknown", "timeout", "Retry with a longer timeout.")}
	if !ValidProbeURL(raw) {
		return failed, false
	}
	// A diagnostic transport lives for one request. Bound even callers without
	// a deadline, and retain command cancellation while net/http dials a proxy.
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(10 * time.Second)
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	client, err := (route.Fetcher{}).NewZeroRedirectHTTPClient(ctx, store.FetchConfig{Mode: "proxy_url", Route: b.Resolved.ProxyURL}, time.Until(deadline))
	if err != nil {
		return failed, false
	}
	client.Timeout = 0 // the request context owns the whole elapsed-time budget
	defer client.CloseIdleConnections()
	tr := client.Transport.(*http.Transport)
	tr.DisableKeepAlives = true
	tr.ForceAttemptHTTP2 = false
	// Use the command deadline for the dial too. The fetcher's default
	// shorter dial timeout is translated to a generic unreachable error.
	var dialer net.Dialer
	tr.DialContext = func(_ context.Context, network, address string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		if b.Resolved.Type != route.External {
			if err := platform.VerifyTCPPeer(ctx, conn, b.Core); err != nil {
				conn.Close()
				return nil, errProbePeer
			}
		}
		return conn, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return failed, false
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, errProbePeer) && ctx.Err() == nil {
			return Probe{Check: Result("skipped", "route_unavailable", "")}, true
		}
		var ne net.Error
		if ctx.Err() != nil || errors.As(err, &ne) && ne.Timeout() {
			return timeout, false
		}
		return failed, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return failed, false
	}
	body, err := store.ReadBounded(resp.Body, 4<<10)
	if ctx.Err() != nil {
		return timeout, false
	}
	if err != nil && !errors.Is(err, store.ErrInputTooLarge) {
		return failed, false
	}
	invalid := Probe{Check: Result("fail", "invalid_response", "Check the echo response format.")}
	var reply struct {
		IP     string  `json:"ip"`
		Region *string `json:"region"`
	}
	if err != nil || DecodeObject(body, &reply, true) != nil {
		return invalid, false
	}
	addr, err := netip.ParseAddr(reply.IP)
	if err != nil || addr.Zone() != "" {
		return invalid, false
	}
	ip := addr.String()
	if reply.Region == nil {
		return Probe{Check: Result("warn", "region_unknown", "Use an echo service that reports a region."), IP: &ip}, false
	}
	if !probeRegion.MatchString(*reply.Region) {
		return invalid, false
	}
	return Probe{Check: Result("pass", "observed", ""), IP: &ip, Region: reply.Region}, false
}
