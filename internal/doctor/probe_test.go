package doctor

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
)

func TestV3DoctorProbe(t *testing.T) {
	t.Run("urls", func(t *testing.T) {
		for _, raw := range []string{"https://echo.invalid", "https://example.invalid:443/ip", "http://[::1]:8080/", "http://127.0.0.2/v1"} {
			if !ValidProbeURL(raw) {
				t.Errorf("rejected URL %q", raw)
			}
		}
		for _, raw := range []string{
			"", "echo.invalid", "https:///echo", "http://localhost/", "http://192.0.2.123", "http://127.0.0.1.invalid",
			"https://u:p@echo.invalid", "http://127.0.0.1/?", "https://echo.invalid/x?a", "http://127.0.0.1/#",
			"https://echo.invalid/#x", "https://echo.invalid:0/", "https://echo.invalid:65536", "https://echo.invalid:",
			"https://echo.invalid:bad/", "https://echo.invalid/f oo", "ftp://127.0.0.1", "http://[::1%25eth0]",
		} {
			if ValidProbeURL(raw) {
				t.Errorf("accepted URL %q", raw)
			}
		}
	})
	trap := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("direct, redirected or ambient request reached trap")
	}))
	defer trap.Close()
	for _, key := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(key, trap.URL)
	}
	t.Setenv("NO_PROXY", "*")
	t.Setenv("no_proxy", "*")
	echo := trap.URL + "/private-canary"
	stable := func(context.Context) bool { return true }
	t.Run("refused_proxy", func(t *testing.T) {
		proxy := httptest.NewServer(http.NotFoundHandler())
		proxy.Close()
		b := Binding{Resolved: route.ResolvedRoute{Type: route.External, ProxyURL: proxy.URL}}
		p, mismatch := RunProbe(t.Context(), b, echo, stable)
		if mismatch || p.Check.Reason != "probe_failed" || p.IP != nil || p.Region != nil {
			t.Fatal(p)
		}
	})
	const reply = `{"ip":"2001:0DB8:0:0::1","region":"eu_W-1"}`
	limit := reply + strings.Repeat(" ", 4096-len(reply))
	for _, tc := range []struct{ name, body, reason string }{
		{"valid", reply, "observed"}, {"managed", reply, "observed"}, {"at_limit", limit, "observed"}, {"too_long", limit + " ", "invalid_response"},
		{"absent", `{"ip":"192.0.2.1"}`, "region_unknown"}, {"null", `{"ip":"192.0.2.1","region":null}`, "region_unknown"},
		{"malformed", `{"ip":"bad"}`, "invalid_response"}, {"zone", `{"ip":"fe80::2%eth0"}`, "invalid_response"},
		{"duplicate", `{"ip":"192.0.2.1","ip":"192.0.2.1"}`, "invalid_response"}, {"case", `{"IP":"192.0.2.1"}`, "invalid_response"},
		{"wrong_type", `{"ip":true}`, "invalid_response"}, {"missing", `{"region":"US"}`, "invalid_response"},
		{"unexpected", `{"ip":"192.0.2.1","note":"private-canary"}`, "invalid_response"},
		{"bad_region", `{"ip":"192.0.2.1","region":"a b"}`, "invalid_response"},
		{"long_region", `{"ip":"192.0.2.1","region":"` + strings.Repeat("a", 33) + `"}`, "invalid_response"},
		{"trailing", reply + "{}", "invalid_response"}, {"redirect", reply, "probe_failed"}, {"status", reply, "probe_failed"},
		{"hang", "", "timeout"}, {"before", reply, "publication_changed"}, {"after", reply, "publication_changed"},
		{"cancel_at_cutoff", reply, "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gets atomic.Int32
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gets.Add(1)
				if r.Method != "GET" || r.RequestURI != echo || r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Cookie") != "" {
					t.Error("unexpected probe request")
				}
				w.Header().Set("X-Test", "private-canary")
				switch tc.name {
				case "hang":
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					return
				case "redirect":
					w.Header().Set("Location", trap.URL)
					w.WriteHeader(http.StatusFound)
				case "status":
					w.WriteHeader(http.StatusForbidden)
				}
				io.WriteString(w, tc.body)
			}))
			defer proxy.Close()
			b := Binding{Resolved: route.ResolvedRoute{Route: "work", Type: route.External, ProxyURL: proxy.URL, NoProxy: "*"}}
			if tc.name == "managed" {
				b.Resolved.Type = route.Pinned
				b.Core = probeIdentity(t, os.Getpid())
			}
			budget := 2 * time.Second
			if tc.name == "hang" {
				budget = 200 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), budget)
			defer cancel()
			guard := func(context.Context) bool {
				if tc.name == "cancel_at_cutoff" && gets.Load() > 0 {
					cancel()
				}
				return tc.name != "before" && (tc.name != "after" || gets.Load() == 0)
			}
			p, mismatch := RunProbe(ctx, b, echo, guard)
			want := int32(1)
			if tc.name == "before" {
				want = 0
			}
			if mismatch || gets.Load() != want || p.Check.Reason != tc.reason {
				t.Fatalf("got %+v mismatch=%t GETs=%d", p, mismatch, gets.Load())
			}
			wire, _ := json.Marshal(p)
			if strings.Contains(string(wire), "private-canary") {
				t.Fatal("probe leaked raw input")
			}
			switch tc.reason {
			case "observed":
				if p.Check.Status != "pass" || p.IP == nil || *p.IP != "2001:db8::1" || p.Region == nil || *p.Region != "eu_W-1" {
					t.Fatal(string(wire))
				}
			case "region_unknown":
				if p.Check.Status != "warn" || p.IP == nil || *p.IP != "192.0.2.1" || p.Region != nil || p.Check.Hint == nil {
					t.Fatal(string(wire))
				}
			default:
				status := "fail"
				if tc.reason == "timeout" || tc.reason == "publication_changed" {
					status = "unknown"
				}
				if p.Check.Status != status || p.IP != nil || p.Region != nil || p.Check.Hint == nil {
					t.Fatal(string(wire))
				}
			}
		})
	}
	t.Run("peer_swap", func(t *testing.T) {
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		addr := l.Addr().(*net.TCPAddr)
		fd, err := l.File()
		if err != nil {
			t.Fatal(err)
		}
		defer fd.Close()
		child := exec.CommandContext(t.Context(), "/bin/sleep", "10")
		child.ExtraFiles = []*os.File{fd}
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if child.ProcessState == nil {
				child.Process.Kill()
				child.Wait()
			}
		}()
		// Release the parent's references so the child is the sole owner of the
		// listening socket (Darwin rejects shared fileglobs as ambiguous).
		fd.Close()
		l.Close()
		id := probeIdentity(t, child.Process.Pid)
		if owned, err := platform.VerifyTCPListener(id, addr.AddrPort()); err != nil || !owned {
			t.Fatalf("fixture ownership: %t %v", owned, err)
		}
		b := Binding{Resolved: route.ResolvedRoute{Route: "work", Type: route.Pinned, ProxyURL: "http://" + addr.String()}, Core: id}
		child.Process.Kill()
		child.Wait()
		replacement, err := net.ListenTCP("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer replacement.Close()
		received := make(chan bool, 1)
		go func() {
			replacement.SetDeadline(time.Now().Add(3 * time.Second))
			conn, err := replacement.Accept()
			if err != nil {
				received <- false
				return
			}
			defer conn.Close()
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			var first [1]byte
			n, err := conn.Read(first[:])
			received <- n == 0 && err == io.EOF
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		guardCalls := 0
		p, mismatch := RunProbe(ctx, b, echo, func(context.Context) bool {
			guardCalls++
			return guardCalls == 1 // post-check drift cannot hide a peer mismatch
		})
		if !mismatch || p.IP != nil || p.Region != nil || !<-received {
			t.Fatalf("unsafe peer result %+v mismatch=%t", p, mismatch)
		}
	})
}

func probeIdentity(t *testing.T, pid int) platform.ProcessIdentity {
	t.Helper()
	boot, err := platform.BootID()
	if err != nil {
		t.Fatal(err)
	}
	start, err := platform.ProcessStarttime(pid)
	if err != nil {
		t.Fatal(err)
	}
	dev, ino, err := platform.ProcessExeIdentity(pid)
	if err != nil {
		t.Fatal(err)
	}
	return platform.NativeProcessIdentity(pid, os.Geteuid(), boot, start, dev, ino)
}
