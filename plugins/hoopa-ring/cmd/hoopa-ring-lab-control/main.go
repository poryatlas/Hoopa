// Command hoopa-ring-lab-control is a disposable test fixture. Build this
// command separately from the release plugin. Its single stdout record and
// stdin lifetime belong to the supervising test process.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/peer"

	"golang.org/x/sys/unix"
	"tailscale.com/derp/derpserver"
	"tailscale.com/envknob"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netns"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

const (
	loopback = "127.0.0.1:0"
	suffix   = "lab-example.ts.net"
	tailnet  = "tn-example"
)

type node struct {
	ID   string     `json:"stable_id"`
	Name string     `json:"hostname"`
	Key  string     `json:"node_key"`
	IP   netip.Addr `json:"ipv4"`
	IP6  netip.Addr `json:"ipv6"`
}

type ready struct {
	ControlURL string `json:"control_url"`
	CA         string `json:"ca_pem"`
	AdminURL   string `json:"admin_url"`
	Suffix     string `json:"magic_dns_suffix"`
	Tailnet    string `json:"tailnet_id"`
	Peers      []node `json:"peers"`
}

type inventory struct {
	Count   int    `json:"count"`
	Nodes   []node `json:"nodes"`
	Managed []node `json:"managed"`
}

// GatePeers is an optional source ACL for H. An explicit [] denies all
// seeded clients. Relay controls the official Relay and RelayTarget grants.
type grants struct {
	GatePeers []string `json:"gate_peers"`
	Relay     bool     `json:"relay"`
}

type sshPeerStat struct {
	conns atomic.Int64
	bytes atomic.Int64
}

type lab struct {
	control   *testcontrol.Server
	clients   map[string]*tsnet.Server // immutable once admin starts
	sshStats  map[string]*sshPeerStat  // immutable once admin starts
	mu        sync.Mutex
	changed   chan struct{}
	withdrawn map[string]bool
	grants    grants
}

func (l *lab) notifyLocked() {
	close(l.changed)
	l.changed = make(chan struct{})
}

func (l *lab) nodes() inventory {
	var inv inventory
	for _, n := range l.control.AllNodes() {
		p := node{string(n.StableID), n.Hostinfo.Hostname(), n.Key.String(), n.Addresses[0].Addr(), n.Addresses[1].Addr()}
		inv.Nodes = append(inv.Nodes, p)
		if l.clients[p.ID] == nil {
			inv.Managed = append(inv.Managed, p)
		}
	}
	inv.Count = len(inv.Nodes)
	return inv
}

// testcontrol's default streams always publish the complete peer set and
// wildcard ACL. Use its normal map builder and framing, filtering every
// update (including reconnects) so a withdrawn route stays withdrawn.
func (l *lab) mapStream(ctx context.Context, w testcontrol.MapStreamWriter, req *tailcfg.MapRequest) {
	if !req.Stream {
		if !req.ReadOnly {
			l.mu.Lock()
			if n := l.control.Node(req.NodeKey); n != nil {
				n.DiscoKey, n.Cap = req.DiscoKey, req.Version
				if req.Hostinfo != nil {
					n.Hostinfo = req.Hostinfo.View()
					if ni := n.Hostinfo.NetInfo(); ni.Valid() && ni.PreferredDERP() != 0 {
						n.HomeDERP = ni.PreferredDERP()
					}
				}
				// No host interface endpoints are distributed. The only path is the local DERP.
				l.control.UpdateNode(n)
				l.notifyLocked()
			}
			l.mu.Unlock()
		}
		w.SendMapMessage(&tailcfg.MapResponse{})
		return
	}
	for {
		l.mu.Lock()
		changed := l.changed
		res, err := l.control.MapResponse(req)
		if err == nil && res != nil {
			l.filter(res)
		}
		l.mu.Unlock()
		if err != nil || res == nil || w.SendMapMessage(res) != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-time.After(30 * time.Second):
		}
	}
}

func (l *lab) filter(res *tailcfg.MapResponse) {
	var removed []tailcfg.NodeID
	res.Peers = slices.DeleteFunc(res.Peers, func(p *tailcfg.Node) bool {
		if !l.withdrawn[string(p.StableID)] {
			return false
		}
		removed = append(removed, p.ID)
		return true
	})
	// An empty Peers is omitted on the wire and otherwise retains old peers.
	if len(res.Peers) == 0 {
		res.PeersRemoved = removed
	}
	if !l.grants.Relay {
		res.PacketFilter = res.PacketFilter[:1]
	}
	if l.grants.GatePeers != nil && !strings.HasPrefix(string(res.Node.StableID), "n-") {
		var sources []string
		for _, p := range res.Peers {
			if slices.Contains(l.grants.GatePeers, string(p.StableID)) {
				for _, a := range p.Addresses {
					sources = append(sources, a.String())
				}
			}
		}
		if len(sources) == 0 {
			// A zero-length PacketFilter is omitted and would leave the
			// previous allow rule active. Replace the named base explicitly.
			res.PacketFilters = map[string][]tailcfg.FilterRule{"base": res.PacketFilter[1:]}
			res.PacketFilter = nil
		} else {
			res.PacketFilter[0].SrcIPs = sources
		}
	}
}

func (l *lab) admin() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/nodes", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(l.nodes())
	})
	mux.HandleFunc("POST /admin/withdraw-peer", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Peer    string `json:"peer"`
			Restore bool   `json:"restore"`
		}
		if !readJSON(w, r, &in) || l.clients[in.Peer] == nil {
			http.Error(w, "invalid peer", 400)
			return
		}
		l.mu.Lock()
		l.withdrawn[in.Peer] = !in.Restore
		l.notifyLocked()
		l.mu.Unlock()
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /admin/set-grants", func(w http.ResponseWriter, r *http.Request) {
		var in grants
		if !readJSON(w, r, &in) {
			http.Error(w, "invalid grants", 400)
			return
		}
		for _, id := range in.GatePeers {
			if l.clients[id] == nil {
				http.Error(w, "unknown peer", 400)
				return
			}
		}
		l.mu.Lock()
		l.grants = in
		l.notifyLocked()
		l.mu.Unlock()
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /admin/dial-gate", l.dialGate)
	mux.HandleFunc("GET /admin/ssh-stats", func(w http.ResponseWriter, r *http.Request) {
		type peerStatDTO struct {
			Conns         int64 `json:"conns"`
			BytesReceived int64 `json:"bytes_received"`
		}
		peers := make(map[string]peerStatDTO, len(l.sshStats))
		for id, st := range l.sshStats {
			peers[id] = peerStatDTO{
				Conns:         st.conns.Load(),
				BytesReceived: st.bytes.Load(),
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"peers": peers})
	})
	return mux
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF
}

// Only the one enrolled H is reachable through this endpoint. Stream the
// HTTP response through to the harness without redirects or host resolution.
func (l *lab) dialGate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Peer string `json:"peer"`
		Port uint16 `json:"port"`
		Path string `json:"path"`
	}
	if !readJSON(w, r, &in) || l.clients[in.Peer] == nil || in.Peer == "n-db" || in.Port == 0 {
		http.Error(w, "invalid Gate", 400)
		return
	}
	if in.Path == "" {
		in.Path = "/id"
	}
	if in.Path != "/id" && in.Path != "/stream" {
		http.Error(w, "invalid path", 400)
		return
	}
	h := l.nodes().Managed
	if len(h) != 1 {
		http.Error(w, "expected exactly one H", 409)
		return
	}
	dst := netip.AddrPortFrom(h[0].IP, in.Port)
	transport := &http.Transport{DisableKeepAlives: true, ResponseHeaderTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			return peer.NewNetstackDialer(l.clients[in.Peer]).DialPeerTCP(ctx, dst)
		}}
	req, err := http.NewRequestWithContext(r.Context(), "GET", "http://"+dst.String()+in.Path, nil)
	if err != nil {
		http.Error(w, "invalid destination", 400)
		return
	}
	res, err := transport.RoundTrip(req)
	if err != nil {
		http.Error(w, "Gate unavailable", 502)
		return
	}
	defer res.Body.Close()
	w.WriteHeader(res.StatusCode)
	buf := make([]byte, 4096)
	for {
		n, err := res.Body.Read(buf)
		if n > 0 {
			if _, e := w.Write(buf[:n]); e != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
		if err != nil {
			return
		}
	}
}

func peerHTTP() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /id", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "PEER") })
	mux.HandleFunc("GET /stream", func(w http.ResponseWriter, r *http.Request) {
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for i := 1; ; i++ {
			if _, err := fmt.Fprintln(w, i); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-tick.C:
			}
		}
	})
	return mux
}

func serveSTUN(c *net.UDPConn) {
	var buf [2048]byte
	for {
		n, src, err := c.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			return
		}
		if tx, err := stun.ParseBindingRequest(buf[:n]); err == nil {
			c.WriteToUDPAddrPort(stun.Response(tx, src), src)
		}
	}
}

// Use a fresh trust anchor per process instead of httptest's shared key.
func certificate() (tls.Certificate, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, err
}

func startHTTP(h http.Handler, cert *tls.Certificate) (*httptest.Server, error) {
	ln, err := net.Listen("tcp4", loopback)
	if err != nil {
		return nil, err
	}
	s := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}}
	if cert != nil {
		s.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
		s.StartTLS()
	} else {
		s.Start()
	}
	return s, nil
}

func localOnly(ctx context.Context, network, addr string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || !ap.Addr().IsLoopback() {
		return nil, errors.New("non-loopback lab dial")
	}
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

func configureLab() {
	netns.SetEnabled(false)
	for _, name := range []string{"TS_ASSUME_NETWORK_UP_FOR_TEST", "TS_NO_LOGS_NO_SUPPORT", "TS_DISABLE_PORTMAPPER", "TS_DEBUG_ALWAYS_USE_DERP"} {
		envknob.Setenv(name, "1")
	}
	for _, name := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		os.Unsetenv(name)
	}
}

func run(ctx context.Context, gatePeers string, out io.Writer) error {
	configureLab()
	dir, err := os.MkdirTemp("", "hoopa-ring-lab-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	cert, err := certificate()
	if err != nil {
		return err
	}
	derp := derpserver.New(key.NewNode(), logger.Discard)
	defer derp.Close()
	ds, err := startHTTP(derpserver.AddWebSocketSupport(derp, derpserver.Handler(derp)), &cert)
	if err != nil {
		return err
	}
	defer ds.Close()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	wg.Go(func() { serveSTUN(udp) })
	defer func() { udp.Close(); wg.Wait() }()
	const ip = "127.0.0.1"
	dmap := &tailcfg.DERPMap{OmitDefaultRegions: true, Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: {RegionID: 1, RegionCode: "lab", Nodes: []*tailcfg.DERPNode{{
			Name: "1a", RegionID: 1, HostName: ip, IPv4: ip, IPv6: "none", STUNTestIP: ip,
			STUNPort: udp.LocalAddr().(*net.UDPAddr).Port, DERPPort: ds.Listener.Addr().(*net.TCPAddr).Port,
		}}},
	}}
	l := &lab{
		clients:   map[string]*tsnet.Server{},
		sshStats:  map[string]*sshPeerStat{},
		changed:   make(chan struct{}),
		withdrawn: map[string]bool{},
	}
	l.control = &testcontrol.Server{DERPMap: dmap, DNSConfig: &tailcfg.DNSConfig{Proxied: true}, MagicDNSDomain: suffix, TailnetID: tailnet,
		AllOnline: true, PeerRelayGrants: true, Logf: logger.Discard, AltMapStream: l.mapStream}
	ctrl, err := startHTTP(l.control, &cert)
	if err != nil {
		return err
	}
	defer ctrl.Close()
	l.control.HTTPTestServer = ctrl
	roots := x509.NewCertPool()
	roots.AddCert(ctrl.Certificate())
	if err := os.Setenv("GODEBUG", os.Getenv("GODEBUG")+",x509usefallbackroots=1"); err != nil {
		return err
	}
	x509.SetFallbackRoots(roots)
	ids := []string{"n-db"}
	if gatePeers != "" {
		ids = append(ids, strings.Split(gatePeers, ",")...)
	}
	for _, id := range ids {
		if !slices.Contains([]string{"n-db", "n-admin", "n-phone", "n-work"}, id) || l.clients[id] != nil {
			return fmt.Errorf("invalid seed %q", id)
		}
		s := &tsnet.Server{Hostname: strings.TrimPrefix(id, "n-"), Dir: filepath.Join(dir, id), Store: new(mem.Store), Ephemeral: true,
			ControlURL: ctrl.URL, Tailnet: tailnet, SystemDial: localOnly, Logf: logger.Discard, UserLogf: logger.Discard}
		l.clients[id] = s
		defer s.Close()
		startup, cancel := context.WithTimeout(ctx, 20*time.Second)
		st, err := s.Up(startup)
		cancel()
		if err != nil {
			return fmt.Errorf("start %s: %w", id, err)
		}
		l.mu.Lock()
		n := l.control.Node(st.Self.PublicKey)
		n.StableID = tailcfg.StableNodeID(id)
		if id == "n-admin" {
			n.Tags = []string{"tag:ops"}
		}
		l.control.UpdateNode(n)
		l.notifyLocked()
		l.mu.Unlock()
	}
	ln, err := l.clients["n-db"].Listen("tcp", ":8080")
	if err != nil {
		return err
	}
	db := &http.Server{Handler: peerHTTP(), ReadHeaderTimeout: 5 * time.Second}
	wg.Go(func() { db.Serve(ln) })
	defer db.Close()
	for _, id := range ids {
		st := &sshPeerStat{}
		l.sshStats[id] = st
		sshLn, err := l.clients[id].Listen("tcp", ":22")
		if err != nil {
			return fmt.Errorf("listen %s:22: %w", id, err)
		}
		defer sshLn.Close()
		wg.Go(func() {
			for {
				conn, err := sshLn.Accept()
				if err != nil {
					return
				}
				st.conns.Add(1)
				go func(c net.Conn, ps *sshPeerStat) {
					defer c.Close()
					var buf [4096]byte
					for {
						n, err := c.Read(buf[:])
						if n > 0 {
							ps.bytes.Add(int64(n))
						}
						if err != nil {
							return
						}
					}
				}(conn, st)
			}
		})
	}
	prefix := "/" + rand.Text()
	admin, err := startHTTP(http.StripPrefix(prefix, l.admin()), nil)
	if err != nil {
		return err
	}
	defer admin.Close()
	record := ready{ctrl.URL, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ctrl.Certificate().Raw})),
		admin.URL + prefix, suffix, tailnet, l.nodes().Nodes}
	if err := json.NewEncoder(out).Encode(record); err != nil {
		return err
	}
	<-ctx.Done()
	admin.CloseClientConnections()
	return nil
}

func main() {
	peers := flag.String("gate-peers", "", "comma-separated Gate clients (n-admin,n-phone,n-work)")
	flag.Parse()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var wg sync.WaitGroup
	wg.Go(func() {
		defer cancel()
		fds := []unix.PollFd{{Fd: int32(os.Stdin.Fd()), Events: unix.POLLIN}}
		var buf [512]byte
		for ctx.Err() == nil {
			n, err := unix.Poll(fds, 100)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return
			}
			if n > 0 {
				if _, err := os.Stdin.Read(buf[:]); err != nil {
					return
				}
			}
		}
	})
	err := run(ctx, *peers, os.Stdout)
	cancel()
	wg.Wait()
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}
