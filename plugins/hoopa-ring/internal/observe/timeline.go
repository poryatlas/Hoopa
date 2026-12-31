package observe

import (
	"context"
	"encoding/json"
	"io"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
)

const (
	maxLine    = 64 << 10
	eventLimit = 4096
	maxReaders = 16
	queueDepth = 128
	writeLimit = 2 * time.Second
)

type ControlUpdate struct {
	Kind                  string          `json:"kind"`
	ObservationGeneration uint64          `json:"observation_generation"`
	BackendState          string          `json:"backend_state"`
	ControlConnected      *bool           `json:"control_connected"`
	ControlObservation    PrivateEvidence `json:"control_observation"`
	HomeDERP              *uint16         `json:"home_derp"`
	KeyExpiryAtUnixMS     *uint64         `json:"key_expiry_at_unix_ms"`
}

type RelayUpdate struct {
	Kind                  string             `json:"kind"`
	ObservationGeneration uint64             `json:"observation_generation"`
	RelayState            string             `json:"relay_state"`
	ReportedUDPPort       *uint16            `json:"reported_udp_port"`
	LocalCapability       *bool              `json:"local_capability"`
	GrantEvidence         PrivateEvidence    `json:"grant_evidence"`
	AllocatedCount        uint64             `json:"allocated_count"`
	BoundCount            uint64             `json:"bound_count"`
	ActiveCount           *uint64            `json:"active_count"`
	PacketsTXDelta        *uint64            `json:"packets_tx_delta"`
	OverlayBytesTXDelta   *uint64            `json:"overlay_bytes_tx_delta"`
	DirectionalDeltas     *DirectionalDeltas `json:"directional_deltas"`
	Observation           PrivateEvidence    `json:"observation"`
}

type DirectionalDeltas struct {
	ClientAToBPacketsTXDelta      *uint64 `json:"client_a_to_b_packets_tx_delta"`
	ClientAToBOverlayBytesTXDelta *uint64 `json:"client_a_to_b_overlay_bytes_tx_delta"`
	ClientBToAPacketsTXDelta      *uint64 `json:"client_b_to_a_packets_tx_delta"`
	ClientBToAOverlayBytesTXDelta *uint64 `json:"client_b_to_a_overlay_bytes_tx_delta"`
}

type GateUpdate struct {
	Kind              string          `json:"kind"`
	LeaseID           string          `json:"lease_id"`
	LeaseRevision     uint64          `json:"lease_revision"`
	GateName          string          `json:"gate_name"`
	State             string          `json:"state"`
	ListenPort        uint16          `json:"listen_port"`
	Target            string          `json:"target"`
	ExpiresAtUnixMS   uint64          `json:"expires_at_unix_ms"`
	ActiveConnections uint64          `json:"active_connections"`
	Counts            GateCounts      `json:"counts"`
	Observation       PrivateEvidence `json:"observation"`
}

type GateCounts struct {
	Accepted       uint64            `json:"accepted"`
	Allowed        uint64            `json:"allowed"`
	RejectedByCode map[string]uint64 `json:"rejected_by_code"`
	TargetFailures uint64            `json:"target_failures"`
	AppRXBytes     uint64            `json:"app_rx_bytes"`
	AppTXBytes     uint64            `json:"app_tx_bytes"`
}

type PeerDirectoryUpdate struct {
	Kind             string        `json:"kind"`
	Action           string        `json:"action"`
	PeerStableID     string        `json:"peer_stable_id"`
	DirectoryVersion uint64        `json:"directory_version"`
	Peer             *PeerSnapshot `json:"peer"`
}

type frame struct {
	Type      string  `json:"type"`
	Seq       *uint64 `json:"seq,omitempty"`
	Watermark *uint64 `json:"watermark_seq,omitempty"`
	Instance  string  `json:"instance_id"`
	Auth      uint64  `json:"auth_generation"`
	At        uint64  `json:"observed_at_unix_ms"`
	Data      any     `json:"data"`
}

func (f frame) line() []byte {
	b, err := json.Marshal(f)
	if err != nil || len(b) >= maxLine {
		return nil
	}
	return append(b, '\n')
}

type event struct {
	seq  uint64
	at   time.Time
	line []byte
}
type reader struct {
	queue chan event
	done  chan struct{}
}
type timeline struct {
	head, eviction, floor uint64
	events                [eventLimit]event
	history               map[string][]event
	readers               map[*reader]bool
}

func (t *timeline) trim(now time.Time) {
	for id, h := range t.history {
		for len(h) > 0 && now.Sub(h[0].at) >= 24*time.Hour {
			t.eviction = max(t.eviction, h[0].seq)
			h[0] = event{}
			h = h[1:]
		}
		if len(h) == 0 {
			delete(t.history, id)
		} else {
			t.history[id] = h
		}
	}
}
func (t *timeline) record(id string, e event) {
	t.trim(e.at)
	h := t.history[id]
	if len(h) == 0 && len(t.history) >= 128 {
		oldest := e.seq
		var victim string
		for k, v := range t.history {
			if s := v[len(v)-1].seq; s < oldest {
				victim, oldest = k, s
			}
		}
		t.eviction = max(t.eviction, oldest)
		delete(t.history, victim)
	}
	if len(h) == 128 {
		t.eviction = max(t.eviction, h[0].seq)
		h[0] = event{}
		h = h[1:]
	}
	t.history[id] = append(h, e)
}

// History returns independent copies of retained NDJSON records and the
// eviction watermark. It never advertises an evicted interval as complete.
func (o *Observer) History(id string) ([][]byte, uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.trim(time.Now())
	var out [][]byte
	for _, e := range o.history[id] {
		out = append(out, slices.Clone(e.line))
	}
	return out, o.eviction
}
func (t *timeline) drop(r *reader) {
	if t.readers[r] {
		delete(t.readers, r)
		close(r.done)
	}
}

func (o *Observer) emitLocked(at time.Time, id string, data any) bool {
	seq := o.head + 1
	f := frame{Type: "event", Seq: &seq, Instance: o.instance, Auth: o.auth, At: uint64(at.UnixMilli()), Data: data}
	e := event{seq, at, f.line()}
	if e.line == nil {
		return false
	}
	o.head = seq
	o.events[seq%eventLimit] = e
	if id != "" && o.passive {
		o.record(id, e)
	}
	for r := range o.readers {
		select {
		case r.queue <- e:
		default:
			o.drop(r)
			o.signalMaskLocked()
		}
	}
	return true
}

func (o *Observer) Relay(v RelayUpdate) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	v.Kind = "relay_update"
	if v.ObservationGeneration == 0 {
		v.ObservationGeneration = o.generation
	}
	return o.emitLocked(time.Now(), "", v)
}
func (o *Observer) Gate(v GateUpdate) bool {
	if v.State != "open" && v.State != "closed" && v.State != "expired" {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	v.Kind = "gate_update"
	if v.Counts.RejectedByCode == nil {
		v.Counts.RejectedByCode = map[string]uint64{}
	}
	return o.emitLocked(time.Now(), "", v)
}

func (o *Observer) directoryLocked(at time.Time, id string, p *PeerSnapshot) {
	o.directory++
	action := "upsert"
	if p == nil {
		action = "remove"
	}
	o.emitLocked(at, id, PeerDirectoryUpdate{"peer_directory_update", action, id, o.directory, p})
}

type snapshot struct {
	base   frame
	status ipc.Status
	peers  []PeerSnapshot
	gap    any
	replay []event
	resume bool
}

func (s snapshot) line(kind string, data any) []byte {
	f := s.base
	f.Type, f.Data = kind, data
	return f.line()
}

// Encode outside the subscription lock. Chunk lengths include the envelope,
// array punctuation and newline, even with escaped strings and large indices.
func (s snapshot) lines() [][]byte {
	var lines [][]byte
	if s.resume {
		for _, e := range s.replay {
			lines = append(lines, e.line)
		}
		if len(lines) == 0 {
			lines = append(lines, s.line("heartbeat", struct{}{}))
		}
		return lines
	}
	if s.gap != nil {
		lines = append(lines, s.line("gap", s.gap))
	}
	type chunk struct {
		Index int            `json:"chunk_index"`
		Peers []PeerSnapshot `json:"peers"`
	}
	var chunks [][]byte
	peers := s.peers
	for len(peers) > 0 {
		n := min(len(peers), 256)
		for {
			b := s.line("snapshot_peers", chunk{len(chunks), peers[:n]})
			if b != nil {
				chunks = append(chunks, b)
				peers = peers[n:]
				break
			}
			if n == 1 {
				return nil
			}
			n /= 2
		}
	}
	begin := s.line("snapshot_begin", map[string]any{"status": s.status, "peer_total": len(s.peers), "chunk_count": len(chunks)})
	if begin == nil {
		return nil
	}
	lines = append(lines, begin)
	lines = append(lines, chunks...)
	return append(lines, s.line("snapshot_end", map[string]int{"peer_total": len(s.peers)}))
}

func (o *Observer) snapshotLocked(q url.Values, now time.Time) (snapshot, string) {
	head := o.head
	s := snapshot{base: frame{Watermark: &head, Instance: o.instance, Auth: o.auth, At: uint64(now.UnixMilli())}}
	prev := q.Get("watch_instance_id")
	if prev != "" && prev != o.instance {
		s.gap = map[string]any{"reason": "instance_mismatch", "previous_instance_id": prev, "head_seq": head}
	} else if q.Has("after_seq") {
		after, err := strconv.ParseUint(q.Get("after_seq"), 10, 64)
		if err != nil || after > head {
			return s, "invalid_request"
		}
		if head-after <= eventLimit && after >= o.floor {
			s.resume = true
			for i := after; i < head; i++ {
				s.replay = append(s.replay, o.events[(i+1)%eventLimit])
			}
			return s, ""
		}
		reason := "buffer_overflow"
		if after < o.floor {
			reason = "ipn_gap"
		}
		s.gap = map[string]any{"reason": reason, "missing_from": after + 1, "missing_to": head, "head_seq": head}
	}
	s.status = o.projectLocked(o.status, now)
	for _, v := range o.peers {
		s.peers = append(s.peers, v.snapshot(now, o.generation))
	}
	return s, ""
}

// Watch matches ipc.Hooks.Watch. If the authenticated header fails to write,
// IPC never calls the returned function, so expire that pending reservation.
func (o *Observer) Watch(ctx context.Context, gen uint64, q url.Values) (func(io.Writer), string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if gen != o.auth {
		return nil, "generation_mismatch"
	}
	if len(o.readers) >= maxReaders {
		return nil, "budget_exhausted"
	}
	s, code := o.snapshotLocked(q, time.Now())
	if code != "" {
		return nil, code
	}
	r := &reader{make(chan event, queueDepth), make(chan struct{})}
	o.readers[r] = true
	release := func() { o.mu.Lock(); o.drop(r); o.signalMaskLocked(); o.mu.Unlock() }
	pending := time.AfterFunc(5*time.Second, release)
	o.signalMaskLocked()
	return func(w io.Writer) {
		if !pending.Stop() {
			return
		}
		defer release()
		initial := s.lines()
		if len(initial) == 0 {
			return
		}
		for _, line := range initial {
			if !writeLine(ctx, r, w, line) {
				return
			}
		}
		head := *s.base.Watermark
		s = snapshot{}
		tick := time.NewTicker(30 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.done:
				return
			case e := <-r.queue:
				if !writeLine(ctx, r, w, e.line) {
					return
				}
				head = e.seq
			case now := <-tick.C:
				o.mu.Lock()
				f := frame{Type: "heartbeat", Watermark: &head, Instance: o.instance, Auth: o.auth, At: uint64(now.UnixMilli()), Data: struct{}{}}
				o.mu.Unlock()
				if !writeLine(ctx, r, w, f.line()) {
					return
				}
			}
		}
	}, ""
}

func writeLine(ctx context.Context, r *reader, w io.Writer, b []byte) bool {
	if len(b) == 0 || len(b) > maxLine {
		return false
	}
	select {
	case <-ctx.Done():
		return false
	case <-r.done:
		return false
	default:
	}
	write := func() bool { n, err := w.Write(b); return n == len(b) && err == nil }
	// Production IPC passes the authenticated Unix connection directly.
	if d, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return d.SetWriteDeadline(time.Now().Add(writeLimit)) == nil && write()
	}
	done := make(chan bool, 1)
	go func() { done <- write() }()
	timer := time.NewTimer(writeLimit)
	defer timer.Stop()
	select {
	case ok := <-done:
		return ok
	case <-ctx.Done():
	case <-r.done:
	case <-timer.C:
	}
	if c, ok := w.(io.Closer); ok {
		c.Close()
	}
	return false
}
