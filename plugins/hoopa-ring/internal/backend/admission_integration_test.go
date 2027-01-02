package backend

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
)

// Regression test for B-P1-1: backend.Server.IdentitySnapshot must be a pure
// lock-free atomic load (never acquiring s.mu) and immediately expose failed,
// identity_mismatch, and earlier KeyExpiry publications.
func TestBackendIdentitySnapshotLockFreeUnderContention(t *testing.T) {
	node, st, _ := loginFixture(t)
	runningLoginStatus(st)
	node.expected = "net-1"
	node.update(st)
	if id := node.IdentitySnapshot(); !id.Match || id.State != "running" {
		t.Fatalf("expected running matched identity, got %+v", id)
	}

	// Hold node.mu while reading IdentitySnapshot from another goroutine to prove
	// IdentitySnapshot never contends on node.mu.
	node.mu.Lock()
	done := make(chan ipc.Identity, 1)
	go func() {
		done <- node.IdentitySnapshot()
	}()
	select {
	case id := <-done:
		if !id.Match || id.State != "running" {
			node.mu.Unlock()
			t.Fatalf("unexpected snapshot while mu held: %+v", id)
		}
	case <-time.After(time.Second):
		node.mu.Unlock()
		t.Fatal("IdentitySnapshot blocked while backend.Server.mu was held")
	}

	// Publish earlier KeyExpiry while holding node.mu (just like observe() does)
	// and verify IdentitySnapshot observes it immediately without releasing mu.
	exp := time.Now().Add(40 * time.Millisecond).Truncate(time.Millisecond)
	st.Self.KeyExpiry = &exp
	node.update(st)
	id := node.IdentitySnapshot()
	if id.KeyExpiry == nil || *id.KeyExpiry != uint64(exp.UnixMilli()) {
		node.mu.Unlock()
		t.Fatalf("earlier KeyExpiry not visible immediately: %+v", id)
	}

	// Publish identity_mismatch via update() and verify immediate visibility.
	mismatch := *st
	mismatch.CurrentTailnet = &ipnstate.TailnetStatus{StableID: "net-other", MagicDNSSuffix: "other.ts.net."}
	node.update(&mismatch)
	if id := node.IdentitySnapshot(); id.State != "identity_mismatch" || id.Match {
		node.mu.Unlock()
		t.Fatalf("identity_mismatch not visible immediately: %+v", id)
	}
	node.mu.Unlock()

	// Publish failed state (same path as observe() error branch) on a fresh running server.
	node2, st2, _ := loginFixture(t)
	runningLoginStatus(st2)
	node2.expected = "net-1"
	node2.update(st2)
	node2.snapshot.Store(&ipc.Identity{State: "failed"})
	if id := node2.IdentitySnapshot(); id.State != "failed" || id.Match {
		t.Fatalf("failed state not visible immediately: %+v", id)
	}

	// Close() must also atomically invalidate a running identity snapshot.
	node3, st3, _ := loginFixture(t)
	runningLoginStatus(st3)
	node3.expected = "net-1"
	node3.update(st3)
	if err := node3.Close(); err != nil {
		t.Fatal(err)
	}
	if id := node3.IdentitySnapshot(); id.Match || id.State != "stopped" {
		t.Fatalf("Close did not invalidate atomic snapshot: %+v", id)
	}
}

// Regression test for B-05 (P2): observe() must NOT hold backend.Server.mu
// while calling StatusWithoutPeers, and OutboundNode() / IdentitySnapshot()
// must return immediately without blocking even when StatusWithoutPeers stalls.
func TestRegressionR2_B05_OutboundNodeUnblockedDuringStatusWithoutPeers(t *testing.T) {
	t.Run("outbound_and_identity_unblocked_while_status_rpc_stalled", func(t *testing.T) {
		node, st, _ := loginFixture(t)
		runningLoginStatus(st)
		node.expected = "net-1"
		node.update(st)
		node.observeInterval = 5 * time.Millisecond

		enteredStatus := make(chan struct{})
		releaseStatus := make(chan struct{})
		var enteredOnce sync.Once

		rotatedKey := key.NewNode().Public()
		node.client = &local.Client{OmitAuth: true, Transport: loginRoundTripper(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/localapi/v0/status" {
				t.Errorf("unexpected local API call %s", r.URL.Path)
				return nil, context.Canceled
			}
			enteredOnce.Do(func() { close(enteredStatus) })
			select {
			case <-releaseStatus:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
			updated := *st
			selfCopy := *st.Self
			selfCopy.PublicKey = rotatedKey
			updated.Self = &selfCopy
			data, err := json.Marshal(&updated)
			if err != nil {
				return nil, err
			}
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(data))}, nil
		})}
		// Re-publish outbound snapshot with the updated client.
		node.update(st)

		origHash := node.IdentitySnapshot().NodeKeyHash
		ctx, cancel := context.WithCancel(t.Context())
		node.cancel = cancel
		doneObserve := make(chan struct{})
		go func() {
			defer close(doneObserve)
			node.observe(ctx)
		}()
		t.Cleanup(func() {
			cancel()
			select {
			case <-releaseStatus:
			default:
				close(releaseStatus)
			}
			<-doneObserve
		})

		select {
		case <-enteredStatus:
		case <-time.After(2 * time.Second):
			t.Fatal("observe did not invoke StatusWithoutPeers")
		}

		// While StatusWithoutPeers is blocked, OutboundNode(), IdentitySnapshot(),
		// and node.mu MUST NOT be blocked.
		checkDone := make(chan struct{})
		go func() {
			defer close(checkDone)
			srv, lc, exp, suf := node.OutboundNode()
			if srv == nil || lc == nil || exp != "net-1" || suf != "fixture.ts.net" {
				t.Errorf("unexpected OutboundNode while status RPC blocked: srv=%v lc=%v exp=%q suf=%q", srv, lc, exp, suf)
			}
			if id := node.IdentitySnapshot(); !id.Match || id.State != "running" {
				t.Errorf("unexpected IdentitySnapshot while status RPC blocked: %+v", id)
			}
			node.mu.Lock()
			node.mu.Unlock()
		}()
		select {
		case <-checkDone:
		case <-time.After(100 * time.Millisecond):
			t.Fatal("OutboundNode / IdentitySnapshot / mu blocked while StatusWithoutPeers was in flight")
		}

		// Release StatusWithoutPeers and verify observe applies the updated status cleanly.
		close(releaseStatus)
		deadline := time.Now().Add(2 * time.Second)
		for node.IdentitySnapshot().NodeKeyHash == origHash {
			if time.Now().After(deadline) {
				t.Fatal("observe did not apply updated status after StatusWithoutPeers unblocked")
			}
			time.Sleep(5 * time.Millisecond)
		}
	})

	t.Run("close_unblocked_and_late_status_ignored", func(t *testing.T) {
		node, st, _ := loginFixture(t)
		runningLoginStatus(st)
		node.expected = "net-1"
		node.update(st)
		node.observeInterval = 5 * time.Millisecond

		enteredStatus := make(chan struct{})
		releaseStatus := make(chan struct{})
		var enteredOnce sync.Once

		node.client = &local.Client{OmitAuth: true, Transport: loginRoundTripper(func(r *http.Request) (*http.Response, error) {
			enteredOnce.Do(func() { close(enteredStatus) })
			<-releaseStatus
			data, err := json.Marshal(st)
			if err != nil {
				return nil, err
			}
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(data))}, nil
		})}
		node.update(st)

		ctx, cancel := context.WithCancel(t.Context())
		node.cancel = cancel
		doneObserve := make(chan struct{})
		go func() {
			defer close(doneObserve)
			node.observe(ctx)
		}()

		select {
		case <-enteredStatus:
		case <-time.After(2 * time.Second):
			t.Fatal("observe did not invoke StatusWithoutPeers")
		}

		// Close() must complete immediately even though StatusWithoutPeers is still blocked.
		closeDone := make(chan error, 1)
		go func() {
			closeDone <- node.Close()
		}()
		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatalf("Close failed: %v", err)
			}
		case <-time.After(200 * time.Millisecond):
			t.Fatal("Close() blocked on in-flight StatusWithoutPeers")
		}

		// Now let the stale StatusWithoutPeers finish and verify observe exits without
		// resurrecting running identity or OutboundNode.
		close(releaseStatus)
		select {
		case <-doneObserve:
		case <-time.After(2 * time.Second):
			t.Fatal("observe did not exit after Close")
		}
		if id := node.IdentitySnapshot(); id.State != "stopped" || id.Match {
			t.Fatalf("late StatusWithoutPeers corrupted stopped state: %+v", id)
		}
		if srv, lc, _, _ := node.OutboundNode(); srv != nil || lc != nil {
			t.Fatal("OutboundNode returned non-nil after Close")
		}
	})
}
