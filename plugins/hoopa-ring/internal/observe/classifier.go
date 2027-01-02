// Package observe projects an already-running Ring node into private Protocol 2
// evidence. Its observation epoch is independent of policy authorization.
package observe

import (
	"net/netip"
	"slices"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

const pathFresh = 15 * time.Second

type PrivateEvidence = ipc.Evidence

type PeerSnapshot struct {
	PeerStableID          string          `json:"peer_stable_id"`
	Alias                 string          `json:"alias"`
	ObservationGeneration uint64          `json:"observation_generation"`
	Online                *bool           `json:"online"`
	LastSeenUnixMS        *uint64         `json:"last_seen_unix_ms"`
	LastHandshakeUnixMS   *uint64         `json:"last_handshake_unix_ms"`
	HomeDERP              *uint16         `json:"home_derp"`
	Path                  string          `json:"path"`
	RTTMS                 *float64        `json:"rtt_ms"`
	BaselineRTTMS         *float64        `json:"baseline_rtt_ms"`
	Observation           PrivateEvidence `json:"observation"`
}
type PathTransition struct {
	Kind                  string          `json:"kind"`
	PeerStableID          string          `json:"peer_stable_id"`
	ObservationGeneration uint64          `json:"observation_generation"`
	PreviousPath          *string         `json:"previous_path"`
	Path                  string          `json:"path"`
	Region                *uint16         `json:"region"`
	RTTMS                 *float64        `json:"rtt_ms"`
	BaselineRTTMS         *float64        `json:"baseline_rtt_ms"`
	DeltaRTTMS            *float64        `json:"delta_rtt_ms"`
	LastHandshakeUnixMS   *uint64         `json:"last_handshake_unix_ms"`
	ProbeInducedChange    *bool           `json:"probe_induced_change"`
	Observation           PrivateEvidence `json:"observation"`
}

func ptr[T any](v T) *T { return &v }
func stamp(at time.Time) *uint64 {
	if at.IsZero() || at.UnixMilli() <= 0 {
		return nil
	}
	return ptr(uint64(at.UnixMilli()))
}
func region(id tailcfg.DERPRegionID) *uint16 {
	if id <= 0 || id > 65535 {
		return nil
	}
	return ptr(uint16(id))
}
func evidence(source, confidence string, at time.Time) ipc.Evidence {
	return age(ipc.Evidence{Source: source, Observed: stamp(at), Confidence: confidence, Coverage: "complete"}, at, pathFresh)
}
func age(e ipc.Evidence, now time.Time, limit time.Duration) ipc.Evidence {
	if e.Observed == nil || now.UnixMilli() < int64(*e.Observed) {
		return ipc.Evidence{Source: e.Source, Freshness: "unknown", Confidence: "unknown", Coverage: "unknown"}
	}
	ms := uint64(now.UnixMilli()) - *e.Observed
	e.Age = &ms
	e.Freshness = "fresh"
	if ms > uint64(limit.Milliseconds()) {
		e.Freshness = "stale"
	}
	return e
}

func direct(endpoint string) bool {
	a, err := netip.ParseAddrPort(endpoint)
	return err == nil && a.Port() != 0 && a.Addr().Zone() == "" && a.Addr().IsGlobalUnicast()
}

// A successful Disco reply is the only positive proof of DERP transport.
func disco(p *ipnstate.PingResult) (string, *uint16) {
	switch {
	case p == nil || p.Err != "" || p.IsLocalIP:
	case p.Endpoint != "":
		if direct(p.Endpoint) && p.PeerRelay == "" && p.DERPRegionID == 0 {
			return "direct", nil
		}
	case p.PeerRelay != "":
		if p.DERPRegionID == 0 {
			return "peer_relay", nil
		}
	case region(p.DERPRegionID) != nil:
		return "derp", region(p.DERPRegionID)
	}
	return "unknown", nil
}

func recent(now, at time.Time) bool {
	return !at.IsZero() && !now.Before(at) && now.Sub(at) <= pathFresh
}

// relayOverlap is corroboration for this peer's business interval, never a
// generic local Relay session count or the peer's home region alone.
func passivePath(p *ipnstate.PeerStatus, at, now time.Time, business, relayOverlap bool) string {
	switch {
	case p == nil || !p.InNetworkMap || !recent(now, at):
	case !p.Active:
		if !business && !recent(now, p.LastHandshake) && !recent(now, p.LastWrite) {
			return "idle"
		}
	case p.CurAddr != "":
		if direct(p.CurAddr) && p.PeerRelay == "" {
			return "direct"
		}
	case p.PeerRelay != "":
		return "peer_relay"
	case business && relayOverlap && p.Relay != "":
		return "derp_likely"
	}
	return "unknown"
}

type peerView struct {
	PeerSnapshot
	nodeID      tailcfg.NodeID
	dnsName     string
	peerRelay   string
	addresses   []netip.Addr
	verifiedIPs []netip.Addr
	addr        netip.Addr
	expires     time.Time
	endpoint    string
	business    time.Time
	observed    time.Time
	rtts        map[string][]float64
}

func (v *peerView) hasVerifiedIP(ip netip.Addr) bool {
	if v == nil || !ip.IsValid() {
		return false
	}
	if len(v.verifiedIPs) > 0 {
		return slices.Contains(v.verifiedIPs, ip)
	}
	return v.addr.IsValid() && v.addr == ip && eligibleIP(v.addr)
}

func (v *peerView) snapshot(now time.Time, gen uint64) PeerSnapshot {
	p := v.PeerSnapshot
	p.Observation = age(p.Observation, now, pathFresh)
	if p.ObservationGeneration != gen || p.Observation.Freshness != "fresh" {
		p.Path, p.RTTMS, p.BaselineRTTMS = "unknown", nil, nil
		if p.ObservationGeneration != gen {
			p.Observation = evidence("unknown", "unknown", time.Time{})
			p.ObservationGeneration = gen
		}
	}
	return p
}

func median(values []float64) float64 {
	a := slices.Sorted(slices.Values(values))
	return (a[(len(a)-1)/2] + a[len(a)/2]) / 2
}

func (o *Observer) pathLocked(v *peerView, at time.Time, source, path string, reg *uint16, rtt *float64, induced *bool, successes ...float64) {
	if at.Before(v.observed) {
		return
	}
	old := v.Path
	change := old != path || v.ObservationGeneration != o.generation
	var previous *string
	if old != "" {
		previous = ptr(old)
	}
	if v.ObservationGeneration != o.generation {
		v.rtts = nil
	}
	if change {
		v.RTTMS = nil
		v.BaselineRTTMS = nil
	}
	var delta *float64
	if rtt != nil {
		samples := v.rtts[path]
		if len(samples) >= 5 {
			v.BaselineRTTMS = ptr(median(samples))
			delta = ptr(*rtt - *v.BaselineRTTMS)
		}
		if v.rtts == nil {
			v.rtts = make(map[string][]float64)
		}
		if len(successes) == 0 {
			successes = []float64{*rtt}
		}
		samples = append(samples, successes...)
		v.rtts[path] = samples[max(0, len(samples)-20):]
		v.RTTMS = rtt
	}
	v.Path, v.ObservationGeneration, v.observed = path, o.generation, at
	confidence := "high"
	switch path {
	case "unknown":
		confidence = "unknown"
	case "derp_likely":
		confidence = "low"
	}
	v.Observation = evidence(source, confidence, at)
	if change && previous != nil {
		o.emitLocked(at, v.PeerStableID, PathTransition{
			Kind: "path_transition", PeerStableID: v.PeerStableID, ObservationGeneration: o.generation,
			PreviousPath: previous, Path: path, Region: reg, RTTMS: rtt, BaselineRTTMS: v.BaselineRTTMS,
			DeltaRTTMS: delta, LastHandshakeUnixMS: v.LastHandshakeUnixMS, ProbeInducedChange: induced, Observation: v.Observation,
		})
	}
}

// ObserveBusiness records a verified peer observation. The caller captures
// Generation before sampling and supplies overlap only for correlated traffic.
func (o *Observer) ObserveBusiness(gen uint64, p *ipnstate.PeerStatus, at time.Time, relayOverlap bool, rtt *time.Duration) {
	if p == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	v := o.peers[string(p.ID)]
	if !o.passive || !o.ready || v == nil || p.NodeID != v.nodeID || gen != o.generation || !recent(time.Now(), at) || at.Before(v.observed) {
		return
	}
	v.business = at
	path := passivePath(p, at, time.Now(), true, relayOverlap)
	var ms *float64
	if rtt != nil && *rtt >= 0 && path != "unknown" {
		ms = ptr(float64(*rtt) / float64(time.Millisecond))
	}
	if ts := stamp(p.LastHandshake); ts != nil {
		v.LastHandshakeUnixMS = ts
	}
	var reg *uint16
	if path == "derp_likely" {
		reg = v.HomeDERP
	}
	o.pathLocked(v, at, "business", path, reg, ms, nil)
}
