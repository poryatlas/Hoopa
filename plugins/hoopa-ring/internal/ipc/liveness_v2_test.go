package ipc

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"sync/atomic"
	"testing"
	"time"
)

func heartbeatChallenge(seq uint64) string {
	return encode(append(binary.BigEndian.AppendUint64(nil, seq), random(16)...))
}

// Advance the gate and the IPC server from a single synthetic clock.
// Only test binaries can override this clock, before test goroutines start.
var acceleratedClock atomic.Pointer[sample]

func init() {
	native := readClocks
	readClocks = func() sample {
		if now := acceleratedClock.Load(); now != nil {
			return *now
		}
		return native()
	}
}

// ExerciseHeartbeat96Hours drives the authenticated control path for the
// external test package, which supplies live Gate forwarding resources.
func ExerciseHeartbeat96Hours(t *testing.T, resources Resources, target, proof, host string, exchange func()) {
	s, start := fixture(t)
	instance := s.instance
	now := sample{Time: start}
	node := s.backend.(*fakeNode)
	node.id.NodeKeyHash = proof
	advance := func(stamp sample) {
		now = stamp
		node.id.IdentityObservedAtUnixMS = uint64(stamp.UnixMilli())
		acceleratedClock.Store(&stamp)
	}
	advance(now)
	defer acceleratedClock.Store(nil)
	s.sample = readClocks
	node.id.DNSName, node.id.MagicDNSSuffix, node.id.CertDomains = host+".", "lab.ts.net", []string{host}
	node.id.SelfStableID, node.id.TailnetID = "local", "test"
	s.confirmed, s.started, s.live = true, true, after(now, lifetime)
	s.keys = goldenKeys(t)
	s.hooks.Resources = resources
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if s.liveTimer != nil {
			s.liveTimer.Stop()
		}
	}()

	rotate := func() {
		ms := uint64(now.UnixMilli())
		p := testPolicy(ms)
		p.Deadline = Deadline{uint64(maxGrant.Milliseconds()), uint64(now.Add(maxGrant).UnixMilli()), ms}
		p.Inbound.Enabled, p.Outbound.Enabled = true, false
		p.Inbound.Denied = []uint16{}
		generation := s.gen + 1
		p.Inbound.Leases = []Lease{{
			Kind: "service", Protocol: "tcp", ID: "continuous", Revision: generation, GrantSeq: generation, ServiceID: "service", ServiceRevision: 1,
			TargetProof: proof,
			Name:        "demo", Listen: 8443, Target: target, Sources: []SourceFilter{p.Inbound.Global, {"restricted", []string{"peer"}, []string{}}, p.Inbound.Global},
			TTL: p.Deadline.TTL, End: p.Deadline.End,
		}}
		web := p.Inbound.Leases[0]
		web.Name, web.Protocol, web.FQDN, web.ID, web.ServiceID, web.Listen = "web", "https", host, "web", "service-web", 443
		p.Inbound.Leases = append(p.Inbound.Leases, web)
		hash, err := PolicyHash(&p)
		if err != nil {
			t.Fatal(err)
		}
		a := attempt{gen: generation, hash: hash, first: ms}
		if _, code := s.revoke(a, Revoke{generation, hash, p.vector(), []string{}, []string{}, false}); code != "" {
			t.Fatal("revoke", code)
		}
		if _, code := s.prepare(t.Context(), a, Prepare{generation, hash, p}, now); code != "" {
			t.Fatal("prepare", code)
		}
		if _, code := s.commit(t.Context(), a, Commit{generation, hash, Permit{NewID(), instance, generation, hash, 5000, ms + 5000}}, now); code != "" {
			t.Fatal("commit", code)
		}
		exchange()
	}
	rotate()
	var requestSeq uint64
	send := func(id string, first uint64, body []byte, retry bool) []byte {
		if _, code := s.check(); code != "" {
			t.Fatal("check", code)
		}
		requestSeq++
		a := attempt{"POST", "/v2/renew", id, NewID(), "", s.gen, requestSeq, uint64(now.UnixMilli()), first}
		req := signed(s.boot, s.keys, a, body)
		accepted, rec, code := s.verify(req, body, now.Time)
		if code != "" || (rec != nil) != retry {
			t.Fatal("authentication", requestSeq, code)
		}
		reply := s.process(accepted, req, body, rec, code, now)
		if reply.status != 200 {
			t.Fatal("renewal", requestSeq, reply.status)
		}
		if !retry {
			receipt := s.writes[id]
			receipt.data, receipt.status = reply.body, reply.status
			close(receipt.done)
		}
		return reply.body
	}
	const ticks = uint64(96 * time.Hour / heartbeat)
	var peakWrites, peakNonces int
	for seq := uint64(1); seq <= ticks; seq++ {
		elapsed := time.Duration(seq) * heartbeat
		advance(sample{start.Add(elapsed), elapsed})
		s.sweepReceipts(now.Time)
		if elapsed%(maxGrant-15*time.Minute) == 0 {
			rotate()
			if s.heartbeatSeq != seq-1 {
				t.Fatal("rotation reset heartbeat sequence")
			}
		}
		ms := uint64(now.UnixMilli())
		id := NewID()
		challenge := heartbeatChallenge(seq)
		body := marshal(Renew{s.gen, seq, challenge, 13000, ms + 13000})
		reply := send(id, ms, body, false)
		var ack struct {
			OK     bool `json:"ok"`
			Result struct {
				Seq       uint64 `json:"accepted_heartbeat_seq"`
				Challenge string `json:"challenge"`
				End       uint64 `json:"effective_not_after_unix_ms"`
			} `json:"result"`
		}
		if json.Unmarshal(reply, &ack) != nil || !ack.OK || ack.Result.Seq != seq || ack.Result.Challenge != challenge || ack.Result.End != ms+13000 || s.instance != instance || s.live.utc != ms+13000 {
			t.Fatal("wrong receipt", seq)
		}
		if seq%4096 == 0 {
			advance(sample{now.Add(time.Second), elapsed + time.Second})
			live, timer := s.live, s.liveTimer
			if !bytes.Equal(send(id, ms, body, true), reply) || s.live != live || s.liveTimer != timer {
				t.Fatal("replay renewed authorization")
			}
		}
		peakWrites = max(peakWrites, len(s.writes))
		peakNonces = max(peakNonces, len(s.nonces))
	}
	if peakWrites > 12 || peakNonces > 4 || s.heartbeatSeq != 69120 || s.gen != 9 || s.leases["continuous"].lease.GrantSeq != 9 || s.ctx.Err() != nil {
		t.Fatal("continuity", s.heartbeatSeq, s.gen, peakWrites, peakNonces)
	}
	exchange()
	t.Logf("accepted=%d generations=%d peak receipts=%d peak nonces=%d", s.heartbeatSeq, s.gen, peakWrites, peakNonces)
	advance(sample{now.Add(lifetime), now.boot + lifetime})
	if _, code := s.check(); code != "request_expired" || s.ctx.Err() == nil {
		t.Fatal("missed cutoff", code)
	}
	if _, code := s.narrow(Capabilities{}, nil, nil); code != "" {
		t.Fatal("teardown", code)
	}
}

func TestChallengeSequenceFence(t *testing.T) {
	s, _ := fixture(t)
	now := s.sample()
	s.confirmed, s.live = true, after(now, lifetime)
	ms := uint64(now.UnixMilli())
	renew := func(seq uint64, challenge string) string {
		_, code := s.renew(attempt{first: ms}, Renew{0, seq, challenge, 13000, ms + 13000}, now)
		return code
	}
	first := heartbeatChallenge(7)
	if renew(7, first) != "" {
		t.Fatal("skipped sequence rejected")
	}
	defer func() { s.liveTimer.Stop() }()
	for _, tc := range []struct {
		seq       uint64
		challenge string
	}{{7, first}, {6, heartbeatChallenge(6)}, {8, first}, {8, NewID()}, {0, heartbeatChallenge(0)}} {
		if renew(tc.seq, tc.challenge) != "request_expired" {
			t.Fatal("invalid challenge accepted", tc.seq)
		}
	}
	if renew(math.MaxUint64, heartbeatChallenge(math.MaxUint64)) != "" || renew(1, heartbeatChallenge(1)) != "request_expired" {
		t.Fatal("heartbeat counter wrapped")
	}
}

func TestShortSuspend(t *testing.T) {
	t.Run("249ms_within_deadline_trusted", func(t *testing.T) {
		s, _ := fixture(t)
		start, code := s.check()
		if code != "" {
			t.Fatal(code)
		}
		s.confirmed, s.live = true, after(start, lifetime)
		s.publishAdmissionLocked(start)
		// 249ms short pause does not fuse the tracker when no deadline is crossed.
		s.sample = func() sample {
			return sample{start.Add(time.Second), start.boot + time.Second + 249*time.Millisecond}
		}
		if _, code := s.check(); code != "" || s.ctx.Err() != nil {
			t.Fatalf("249ms short pause fused tracker prematurely: code=%q err=%v", code, s.ctx.Err())
		}
	})

	t.Run("249ms_crossing_50ms_deadline_expires", func(t *testing.T) {
		s, _ := fixture(t)
		start, code := s.check()
		if code != "" {
			t.Fatal(code)
		}
		s.confirmed, s.live = true, after(start, 50*time.Millisecond)
		s.publishAdmissionLocked(start)
		// Boot jumps 249ms across a 50ms remaining deadline even though mono/UTC did not cross.
		paused := sample{start.Add(10 * time.Millisecond), start.boot + 249*time.Millisecond}
		s.sample = func() sample { return paused }
		if err := s.CheckAdmissionAt(paused.reading()); err != ErrDeadlineExpired {
			t.Fatalf("lock-free CheckAdmissionAt missed boot deadline crossing: got %v", err)
		}
		if _, code := s.check(); code != "plugin_not_ready" && code != "request_expired" {
			t.Fatalf("expected expiry or fenced after crossing deadline, got %q", code)
		}
		if s.ctx.Err() == nil {
			t.Fatal("instance stayed open after boot deadline crossed")
		}
	})

	t.Run("250ms_masked_suspend_isolates", func(t *testing.T) {
		s, _ := fixture(t)
		start, code := s.check()
		if code != "" {
			t.Fatal(code)
		}
		// A wall correction cancels the 250ms suspend: UTC and process mono read 1s,
		// while the suspend-aware boot clock advances by 1.25s.
		s.sample = func() sample { return sample{start.Add(time.Second), start.boot + time.Second + WakeThreshold} }
		if _, code := s.check(); code != "clock_untrusted" || s.ctx.Err() == nil {
			t.Fatalf("admitted after 250ms masked suspend: code=%q err=%v", code, s.ctx.Err())
		}
		s.sample = func() sample { return sample{start.Add(2 * time.Second), start.boot + 2*time.Second} }
		if _, code := s.check(); code != "plugin_not_ready" {
			t.Fatalf("clock recovery revived old instance: code=%q", code)
		}
	})
}

func TestClockPolicy250msBoundariesAndDeadlineCrossing(t *testing.T) {
	cases := []struct {
		name              string
		wall, mono, boot  time.Duration
		wantTrusted       bool
		wantClass         ClockElapsedClass
		wantSuspendedFlag bool
	}{
		{"gap_9ms", 1009 * time.Millisecond, 1000 * time.Millisecond, 1009 * time.Millisecond, true, ClockElapsedTrusted, false},
		{"gap_10ms", 1010 * time.Millisecond, 1000 * time.Millisecond, 1010 * time.Millisecond, true, ClockElapsedTrusted, false},
		{"gap_249ms", 1249 * time.Millisecond, 1000 * time.Millisecond, 1249 * time.Millisecond, true, ClockElapsedTrusted, false},
		{"gap_250ms", 1250 * time.Millisecond, 1000 * time.Millisecond, 1250 * time.Millisecond, false, ClockElapsedSuspend, true},
		{"gap_500ms", 1500 * time.Millisecond, 1000 * time.Millisecond, 1500 * time.Millisecond, false, ClockElapsedSuspend, true},
		{"masked_250ms", 1000 * time.Millisecond, 1000 * time.Millisecond, 1250 * time.Millisecond, false, ClockElapsedSuspend, true},
		{"boot_lag_9ms_trusted", 1000 * time.Millisecond, 1000 * time.Millisecond, 991 * time.Millisecond, true, ClockElapsedTrusted, false},
		{"boot_lag_10ms_contradiction", 1000 * time.Millisecond, 1000 * time.Millisecond, 990 * time.Millisecond, false, ClockElapsedNegativeSleepGap, false},
		{"utc_backward", -1 * time.Millisecond, 1000 * time.Millisecond, 1000 * time.Millisecond, false, ClockElapsedUTCBackward, false},
		{"mono_backward", 1000 * time.Millisecond, -1 * time.Millisecond, 1000 * time.Millisecond, false, ClockElapsedMonoBackward, false},
		{"boot_backward", 1000 * time.Millisecond, 1000 * time.Millisecond, -1 * time.Millisecond, false, ClockElapsedBootBackward, false},
		{"skew_2000ms_limit", 1000 * time.Millisecond, 3000 * time.Millisecond, 3000 * time.Millisecond, true, ClockElapsedTrusted, false},
		{"skew_2001ms_exceeded", 1000 * time.Millisecond, 3001 * time.Millisecond, 3001 * time.Millisecond, false, ClockElapsedUTCSkew, false},
		{"skew_pos_2001ms_exceeded", 3001 * time.Millisecond, 1000 * time.Millisecond, 1000 * time.Millisecond, false, ClockElapsedUTCSkew, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotClass := ClassifyClockElapsed(tc.wall, tc.mono, tc.boot)
			gotTrusted := TrustedElapsed(tc.wall, tc.mono, tc.boot)
			gotSusp := Suspended(tc.wall, tc.mono, tc.boot)
			if gotClass != tc.wantClass || gotTrusted != tc.wantTrusted || gotSusp != tc.wantSuspendedFlag {
				t.Fatalf("got (class=%s trusted=%v susp=%v), want (class=%s trusted=%v susp=%v)",
					gotClass, gotTrusted, gotSusp, tc.wantClass, tc.wantTrusted, tc.wantSuspendedFlag)
			}
		})
	}

	t.Run("sub_250ms_pause_crosses_heartbeat_deadline", func(t *testing.T) {
		s, _ := fixture(t)
		start, code := s.check()
		if code != "" {
			t.Fatal(code)
		}
		s.confirmed, s.started = true, true
		s.live = after(start, 50*time.Millisecond)
		s.publishAdmissionLocked(start)

		// 150ms boot jump (<250ms so clock is trusted), but crosses the 50ms heartbeat cutoff.
		jumped := sample{start.Add(10 * time.Millisecond), start.boot + 150*time.Millisecond}
		s.sample = func() sample { return jumped }
		if _, code := s.check(); code != "request_expired" || s.ctx.Err() == nil {
			t.Fatalf("heartbeat deadline did not expire on 150ms boot pause: code=%q err=%v", code, s.ctx.Err())
		}
	})

	t.Run("sub_250ms_pause_crosses_policy_deadline", func(t *testing.T) {
		s, _ := fixture(t)
		start, code := s.check()
		if code != "" {
			t.Fatal(code)
		}
		s.confirmed, s.started = true, true
		s.live = after(start, lifetime)
		s.effective = Capabilities{Outbound: true}
		policyCut := after(start, 50*time.Millisecond)
		s.active = &grant{outer: policyCut, limits: [4]cutoff{policyCut, policyCut, policyCut, policyCut}}
		s.publishAdmissionLocked(start)

		// 150ms boot jump (<250ms so clock is trusted) crosses the 50ms policy cutoff
		// even though heartbeat still has >12s remaining and mono/UTC only moved 10ms.
		jumped := sample{start.Add(10 * time.Millisecond), start.boot + 150*time.Millisecond}
		if err := s.CheckAdmissionAt(jumped.reading()); err != ErrWindowClosed {
			t.Fatalf("CheckAdmissionAt did not enforce policy boot cutoff: got %v, want %v", err, ErrWindowClosed)
		}
		if s.ctx.Err() == nil || !s.AdmissionSnapshot().Fenced {
			t.Fatal("CheckAdmissionAt failure did not fence server")
		}
	})
}
