package backend

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/certificate"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

func discard(string, ...any) {}

// Keep the confirmed stable ID separate from mutable upstream profile prefs.
// A different network requires verified logout, even after a cold restart.
const bindingKey ipn.StateKey = "_hoopa_ring_tailnet"

func boundTailnet(store ipn.StateStore, expected string) (string, bool) {
	data, err := store.ReadState(bindingKey)
	if err == ipn.ErrStateNotExist {
		return expected, true
	}
	return string(data), err == nil && ipc.ValidStableID(string(data)) && (expected == "" || expected == string(data))
}

type outboundSnapshot struct {
	server   *tsnet.Server
	client   *local.Client
	expected string
	suffix   string
}

type Server struct {
	LabMode               bool
	observeInterval       time.Duration
	mu                    sync.Mutex
	gen                   uint64
	lock                  *os.File
	server                *tsnet.Server
	client                *local.Client
	cancel                context.CancelFunc
	closed                bool
	ref, expected, suffix string
	// A companion-only pin can survive a lost confirmation reply. Keep it
	// as a constraint, but require fresh approval from an unbound daemon.
	pinned   string
	snapshot atomic.Pointer[ipc.Identity]
	outbound atomic.Pointer[outboundSnapshot]
}

func (s *Server) Identity() ipc.Identity {
	if id := s.snapshot.Load(); id != nil {
		return *id
	}
	return ipc.Identity{State: "stopped"}
}

// IdentitySnapshot returns the latest backend identity via a pure lock-free
// atomic pointer load without acquiring s.mu.
func (s *Server) IdentitySnapshot() ipc.Identity {
	return s.Identity()
}

func labRoots(v ipc.Up, lab bool) (*x509.CertPool, bool) {
	if v.ControlURL == "" && v.ControlCA == "" {
		return nil, !lab
	}
	u, err := url.Parse(v.ControlURL)
	if !lab || err != nil || u.Scheme != "https" && u.Scheme != "http" || u.User != nil || u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" ||
		u.Hostname() == "::1" && !strings.HasPrefix(u.Host, "[::1]") || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return nil, false
	}
	pool := x509.NewCertPool()
	return pool, pool.AppendCertsFromPEM([]byte(v.ControlCA))
}
func suffix(v string) string { return strings.TrimSuffix(strings.ToLower(v), ".") }

func (s *Server) Up(ctx context.Context, v ipc.Up) (ipc.Operation, string) {
	roots, ok := labRoots(v, s.LabMode)
	if !ok || v.Identity == "" || !ipc.ValidNode(v) || v.Dir == "" || v.Tailnet != "" && !ipc.ValidStableID(v.Tailnet) {
		return ipc.Operation{}, "invalid_request"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.server != nil || ctx.Err() != nil {
		return ipc.Operation{}, "plugin_not_ready"
	}
	f, err := lockIdentity(v.Dir)
	if err != nil {
		if err == identityBusy {
			return ipc.Operation{}, "identity_in_use"
		}
		return ipc.Operation{}, "invalid_request"
	}
	guarded, err := guardedStore(v.Dir)
	if err != nil {
		f.Close()
		return ipc.Operation{}, "relay_unavailable"
	}
	pinned, ok := boundTailnet(guarded, v.Tailnet)
	if !ok {
		f.Close()
		return ipc.Operation{}, "plugin_not_ready"
	}
	if roots != nil {
		// tsnet has no per-Server root option. In a dedicated lab process only,
		// replace ambient system roots with the supplied loopback CA.
		if os.Setenv("GODEBUG", "x509usefallbackroots=1") != nil {
			f.Close()
			return ipc.Operation{}, "invalid_request"
		}
		x509.SetFallbackRoots(roots)
	}
	s.gen++
	s.lock = f
	s.ref, s.expected, s.suffix, s.pinned = v.Identity, v.Tailnet, suffix(v.Suffix), pinned
	s.server = &tsnet.Server{Dir: v.Dir, Store: guarded, Hostname: v.Hostname, Port: v.Port, Tailnet: tailcfg.StableTailnetID(pinned), ControlURL: v.ControlURL, Logf: discard, UserLogf: discard}
	if ctx.Err() != nil || s.server.Start() != nil {
		return ipc.Operation{}, "plugin_not_ready"
	}
	s.client, err = s.server.LocalClient()
	if err != nil {
		return ipc.Operation{}, "plugin_not_ready"
	}
	s.outbound.Store(nil)
	s.snapshot.Store(&ipc.Identity{State: "starting"})
	if st, err := s.client.StatusWithoutPeers(ctx); err == nil && st != nil {
		s.update(st)
	}
	if ctx.Err() != nil {
		return ipc.Operation{}, "operation_timeout"
	}
	life, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	go s.observe(life)
	return ipc.Operation{ID: ipc.NewID(), State: s.Identity().State}, ""
}

func (s *Server) update(st *ipnstate.Status) {
	prior := s.Identity()
	prev := prior.State
	if prev == "identity_mismatch" || prev == "auth_logout" || prev == "failed" {
		return
	}
	id := ipc.Identity{State: "starting"}
	switch st.BackendState {
	case "Running":
		tn := st.CurrentTailnet
		switch {
		case tn == nil || !ipc.ValidStableID(string(tn.StableID)) ||
			s.pinned != "" && string(tn.StableID) != s.pinned ||
			s.expected != "" && string(tn.StableID) != s.expected ||
			s.suffix != "" && suffix(tn.MagicDNSSuffix) != s.suffix:
			id.State = "identity_mismatch"
		case s.expected == "":
			id = runningIdentity(st)
		case s.server != nil && prev != "running" && ipn.WriteState(s.server.Store, bindingKey, []byte(s.expected)) != nil:
			id.State = "failed"
		default:
			s.setRunning(runningIdentity(st))
			return
		}
	case "NeedsLogin":
		id.State = "needs_login"
		if prev == "auth_login" {
			id.State = prev
		}
	default:
		if prev == "auth_login" {
			id.State = prev
		}
	}
	// Freeze the first candidate across background observations, including
	// the gap between showing the user a network and their confirmation.
	if prev == "needs_confirmation" && (id.State != prev || !sameCandidate(prior, id)) {
		id = ipc.Identity{State: "identity_mismatch"}
	}
	s.snapshot.Store(&id)
	s.outbound.Store(nil)
}

func sameCandidate(a, b ipc.Identity) bool {
	return a.TailnetID == b.TailnetID && a.MagicDNSSuffix == b.MagicDNSSuffix &&
		a.SelfStableID == b.SelfStableID && a.NodeKeyHash == b.NodeKeyHash
}

func runningIdentity(st *ipnstate.Status) ipc.Identity {
	id := ipc.Identity{
		State: "needs_confirmation", TailnetID: string(st.CurrentTailnet.StableID),
		MagicDNSSuffix:           ipc.NormalizeDNSName(st.CurrentTailnet.MagicDNSSuffix),
		IdentityObservedAtUnixMS: uint64(time.Now().UnixMilli()),
	}
	if st.Self != nil && st.Self.ID != "" && !st.Self.PublicKey.IsZero() {
		hash := sha256.Sum256([]byte(st.Self.PublicKey.String()))
		id.SelfStableID, id.NodeKeyHash = string(st.Self.ID), hex.EncodeToString(hash[:])
		id.DNSName = ipc.NormalizeDNSName(st.Self.DNSName)
		// Expose at most the one eligible self name. A wildcard, another
		// application domain, or a supplemental SAN cannot grant eligibility.
		if st.CurrentTailnet.MagicDNSEnabled && strings.Count(id.DNSName, ".") == 3 && strings.Count(id.MagicDNSSuffix, ".") == 2 && strings.HasSuffix(id.MagicDNSSuffix, ".ts.net") &&
			strings.HasSuffix(id.DNSName, "."+id.MagicDNSSuffix) {
			for _, raw := range st.CertDomains {
				if ipc.NormalizeDNSName(raw) == id.DNSName {
					id.CertDomains = []string{id.DNSName}
					break
				}
			}
		}
	}
	if st.Self != nil && st.Self.KeyExpiry != nil && !st.Self.KeyExpiry.IsZero() {
		ms := uint64(st.Self.KeyExpiry.UnixMilli())
		id.KeyExpiry = &ms
	}
	return id
}

func (s *Server) setRunning(id ipc.Identity) {
	if s.suffix == "" {
		s.suffix = id.MagicDNSSuffix
	}
	if s.LabMode {
		// An isolated test control server must never reach public ACME.
		id.CertDomains = nil
	}
	id.State, id.Match = "running", true
	s.outbound.Store(&outboundSnapshot{
		server:   s.server,
		client:   s.client,
		expected: s.expected,
		suffix:   s.suffix,
	})
	s.snapshot.Store(&id)
}

func (s *Server) failLocked() {
	prev := s.Identity().State
	if prev == "identity_mismatch" || prev == "auth_logout" || prev == "failed" {
		return
	}
	s.snapshot.Store(&ipc.Identity{State: "failed"})
	s.outbound.Store(nil)
}

func (s *Server) observe(ctx context.Context) {
	interval := s.observeInterval
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		s.mu.Lock()
		if s.closed || ctx.Err() != nil || s.client == nil {
			s.mu.Unlock()
			return
		}
		client := s.client
		gen := s.gen
		s.mu.Unlock()

		check, cancel := context.WithTimeout(ctx, 2*time.Second)
		st, err := client.StatusWithoutPeers(check)
		cancel()

		s.mu.Lock()
		if s.closed || ctx.Err() != nil || s.gen != gen || s.client != client {
			s.mu.Unlock()
			return
		}
		if err != nil || st == nil {
			s.failLocked()
		} else {
			s.update(st)
		}
		s.mu.Unlock()
	}
}

func (s *Server) Login(ctx context.Context, v ipc.Login) (ipc.Operation, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.Identity()
	if s.closed || s.client == nil || s.ref != v.Identity {
		return ipc.Operation{}, "plugin_not_ready"
	}
	if v.Confirm != "" && !ipc.ValidStableID(v.Confirm) || len(v.AuthKey) > 16<<10 {
		return ipc.Operation{}, "invalid_request"
	}
	switch id.State {
	case "needs_confirmation":
		// The observer can finish browser login between the daemon's Up
		// status read and this RPC. Return the existing candidate without
		// reissuing a URL or treating a bare request as consent.
		if v.Confirm == "" && v.AuthKey == "" {
			return ipc.Operation{ID: ipc.NewID(), State: id.State}, ""
		}
		return s.confirmLogin(ctx, v, id)
	case "needs_login":
	default:
		return ipc.Operation{}, "plugin_not_ready"
	}
	if s.expected == "" && v.Confirm == "" && v.AuthKey != "" ||
		v.Confirm != "" && (s.expected != "" && v.Confirm != s.expected || s.pinned != "" && v.Confirm != s.pinned) {
		return ipc.Operation{}, "invalid_request"
	}
	st, err := s.client.StatusWithoutPeers(ctx)
	if ctx.Err() != nil {
		return ipc.Operation{}, "operation_timeout"
	}
	if err != nil || st == nil {
		return ipc.Operation{}, "plugin_not_ready"
	}
	op := ipc.Operation{ID: ipc.NewID(), State: "auth_login"}
	if s.expected == "" {
		s.expected = v.Confirm
	}
	if st.BackendState == "Running" {
		return s.loginRunning(st, op)
	}
	s.snapshot.Store(&ipc.Identity{State: "auth_login"})
	if v.AuthKey != "" {
		err = s.client.Start(ctx, ipn.Options{AuthKey: v.AuthKey})
		v.AuthKey = ""
		if err != nil {
			return ipc.Operation{}, "plugin_not_ready"
		}
		return op, ""
	}
	if s.client.StartLoginInteractive(ctx) != nil {
		return ipc.Operation{}, "plugin_not_ready"
	}
	timer := time.NewTicker(50 * time.Millisecond)
	defer timer.Stop()
	for {
		st, err := s.client.StatusWithoutPeers(ctx)
		if ctx.Err() != nil || err != nil || st == nil {
			return ipc.Operation{}, "operation_timeout"
		}
		if st.BackendState == "Running" {
			return s.loginRunning(st, op)
		}
		if st.AuthURL != "" {
			op.AuthURL = st.AuthURL
			return op, ""
		}
		select {
		case <-ctx.Done():
			return ipc.Operation{}, "operation_timeout"
		case <-timer.C:
		}
	}
}

func (s *Server) loginRunning(st *ipnstate.Status, op ipc.Operation) (ipc.Operation, string) {
	s.update(st)
	op.State = s.Identity().State
	if op.State != "running" && op.State != "needs_confirmation" {
		return ipc.Operation{}, "plugin_not_ready"
	}
	return op, ""
}

func (s *Server) confirmLogin(ctx context.Context, v ipc.Login, observed ipc.Identity) (ipc.Operation, string) {
	if v.AuthKey != "" || v.Confirm == "" || v.Confirm != observed.TailnetID {
		return ipc.Operation{}, "invalid_request"
	}
	st, err := s.client.StatusWithoutPeers(ctx)
	if ctx.Err() != nil {
		return ipc.Operation{}, "operation_timeout"
	}
	if err != nil || st == nil {
		return ipc.Operation{}, "plugin_not_ready"
	}
	s.update(st)
	current := s.Identity()
	if current.State != "needs_confirmation" || !sameCandidate(current, observed) ||
		!ipc.ValidStableID(current.SelfStableID) || current.NodeKeyHash == "" ||
		current.KeyExpiry != nil && *current.KeyExpiry <= uint64(time.Now().UnixMilli()) {
		return ipc.Operation{}, "plugin_not_ready"
	}
	if ctx.Err() != nil {
		return ipc.Operation{}, "operation_timeout"
	}
	if ipn.WriteState(s.server.Store, bindingKey, []byte(v.Confirm)) != nil {
		s.failLocked()
		return ipc.Operation{}, "plugin_not_ready"
	}
	s.expected = v.Confirm
	s.setRunning(current)
	return ipc.Operation{ID: ipc.NewID(), State: "running"}, ""
}

func (s *Server) Logout(ctx context.Context, v ipc.Logout) (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.client == nil || v.Identity != s.ref {
		return "unknown", "invalid_request"
	}
	s.gen++
	s.snapshot.Store(&ipc.Identity{State: "auth_logout"})
	s.outbound.Store(nil)
	if s.cancel != nil {
		s.cancel()
	}
	if s.server.Dir != "" && certificate.Quarantine(s.server.Dir) != nil {
		return "unknown", ""
	}
	if s.client.Logout(ctx) != nil {
		return "unknown", ""
	}
	st, err := s.client.StatusWithoutPeers(ctx)
	if err != nil || st.BackendState != "NeedsLogin" {
		return "unknown", ""
	}
	if s.server.Store.WriteState(bindingKey, nil) != nil {
		return "unknown", ""
	}
	s.expected, s.pinned, s.suffix = "", "", ""
	return "confirmed", ""
}
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	s.gen++
	if prev := s.Identity().State; prev != "identity_mismatch" && prev != "auth_logout" && prev != "failed" {
		s.snapshot.Store(&ipc.Identity{State: "stopped"})
	}
	s.outbound.Store(nil)
	if s.cancel != nil {
		s.cancel()
	}
	if s.lock != nil {
		defer s.lock.Close()
	}
	if s.server != nil {
		return s.server.Close()
	}
	return nil
}

// OutboundNode returns the already started node and its confirmed binding
// without acquiring s.mu. Reading outbound state must never implicitly start
// a tsnet server or block on background status RPCs.
func (s *Server) OutboundNode() (*tsnet.Server, *local.Client, string, string) {
	if !s.Identity().Match {
		return nil, nil, "", ""
	}
	out := s.outbound.Load()
	if out == nil {
		return nil, nil, "", ""
	}
	return out.server, out.client, out.expected, out.suffix
}
