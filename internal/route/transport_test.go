package route

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitRouteFetchTransportDirectAndBounded(t *testing.T) {
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		t.Setenv(key, "http://proxy.invalid:1080")
	}
	t.Setenv("NO_PROXY", "")
	fetch := Fetcher{}
	for _, mode := range []store.FetchConfig{{}, {Mode: "direct"}} {
		transport, err := fetch.transport(t.Context(), mode)
		if err != nil || transport.Proxy != nil {
			t.Fatalf("mode %+v should use Proxy: nil, got %v", mode, err)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "a bounded response")
	}))
	t.Cleanup(server.Close)
	endpoint := server.URL + "/private-path?key=private-query"
	const want = "a bounded response"
	data, err := fetch.Get(t.Context(), endpoint, store.FetchConfig{}, int64(len(want)))
	if err != nil || string(data) != want {
		t.Fatalf("body at exact limit: %q %v", data, err)
	}
	data, err = fetch.Get(t.Context(), endpoint, store.FetchConfig{}, int64(len(want))-1)
	if err == nil || data != nil || !strings.Contains(err.Error(), "size limit") || strings.Contains(err.Error(), "private-") {
		t.Fatalf("body beyond limit: %q %v", data, err)
	}
}

func TestUnitRouteFetchRedirectStripsHeaders(t *testing.T) {
	var hops atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hops.Add(1)
		for _, header := range []string{"Referer", "Authorization", "Cookie"} {
			if r.Header.Get(header) != "" {
				t.Errorf("redirect sent %s on %s", header, r.URL.Path)
			}
		}
		if r.URL.Path == "/next" {
			http.Redirect(w, r, "/finish", http.StatusFound)
			return
		}
		fmt.Fprint(w, "redirected")
	}))
	t.Cleanup(target.Close)
	destination, err := url.Parse(target.URL + "/next")
	if err != nil {
		t.Fatal(err)
	}
	destination.User = url.UserPassword("redirect-fixture", "redirect-credential")
	var requests atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/invalid":
			http.Redirect(w, r, "ftp://127.0.0.1/file", http.StatusFound)
		default:
			if user, _, ok := r.BasicAuth(); !ok || user != "origin-fixture" {
				t.Error("initial subscription request lost its authentication")
			}
			http.Redirect(w, r, destination.String(), http.StatusFound)
		}
	}))
	t.Cleanup(origin.Close)
	source, err := url.Parse(origin.URL + "/private-path?key=fixture-query")
	if err != nil {
		t.Fatal(err)
	}
	source.User = url.UserPassword("origin-fixture", "origin-credential")
	fetch := Fetcher{}
	data, err := fetch.Get(t.Context(), source.String(), store.FetchConfig{}, 32)
	if err != nil || string(data) != "redirected" || hops.Load() != 2 {
		t.Fatalf("cross-origin redirect returned %q after %d target requests: %v", data, hops.Load(), err)
	}
	var proxyHops atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHops.Add(1)
		switch r.URL.Host {
		case source.Host:
			origin.Config.Handler.ServeHTTP(w, r)
		case destination.Host:
			target.Config.Handler.ServeHTTP(w, r)
		default:
			http.Error(w, "unexpected proxy destination", http.StatusBadRequest)
		}
	}))
	t.Cleanup(proxy.Close)
	routed := fixtureFetcher(t, proxy.URL)
	data, err = routed.Get(t.Context(), source.String(), store.FetchConfig{Mode: "route", Route: "fixture"}, 32)
	if err != nil || string(data) != "redirected" || proxyHops.Load() != 3 {
		t.Fatalf("routed fetch returned %q after %d proxy requests: %v", data, proxyHops.Load(), err)
	}
	if _, err := fetch.Get(t.Context(), origin.URL+"/invalid", store.FetchConfig{}, 32); err == nil {
		t.Fatal("invalid redirect target was accepted")
	}
	before := requests.Load()
	if _, err := fetch.Get(t.Context(), origin.URL+"/loop", store.FetchConfig{}, 32); err == nil || requests.Load()-before != 10 {
		t.Fatalf("redirect chain sent %d requests: %v", requests.Load()-before, err)
	}
}

func TestUnitRouteZeroRedirectHTTPClient(t *testing.T) {
	var followed atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		followed.Add(1)
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/destination", http.StatusTemporaryRedirect)
		case "/cross":
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		default:
			followed.Add(1)
		}
	}))
	defer origin.Close()
	var proxied atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
		origin.Config.Handler.ServeHTTP(w, r)
	}))
	defer proxy.Close()
	for _, mode := range []store.FetchConfig{
		{Mode: "direct"}, {Mode: "route", Route: "fixture"}, {Mode: "proxy_url", Route: proxy.URL},
	} {
		t.Run(mode.Mode, func(t *testing.T) {
			before := proxied.Load()
			fetch := fixtureFetcher(t, proxy.URL)
			client, err := fetch.NewZeroRedirectHTTPClient(t.Context(), mode, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			if client.Timeout != time.Second {
				t.Fatalf("timeout = %v", client.Timeout)
			}
			for _, path := range []string{"/same", "/cross"} {
				resp, err := client.Post(origin.URL+path, "application/json", strings.NewReader("{}"))
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusTemporaryRedirect || followed.Load() != 0 {
					t.Fatalf("%s returned status %d and followed %d redirects", path, resp.StatusCode, followed.Load())
				}
			}
			var wantProxyRequests int32
			if mode.Mode != "direct" {
				wantProxyRequests = 2
			}
			if got := proxied.Load() - before; got != wantProxyRequests {
				t.Fatalf("proxy received %d requests, want %d", got, wantProxyRequests)
			}
		})
	}
}

func TestUnitRouteFetchTransportHTTPSProxy(t *testing.T) {
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.URL.IsAbs() || r.URL.Host != "source.invalid" {
			http.Error(w, "expected a proxy request", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, "proxied")
	}))
	t.Cleanup(proxy.Close)
	fetch := fixtureFetcher(t, proxy.URL)
	t.Setenv("NO_PROXY", "*")
	transport, err := fetch.transport(t.Context(), store.FetchConfig{Mode: "route", Route: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	transport.TLSClientConfig = proxy.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	client := http.Client{Transport: transport, Timeout: 5 * time.Second}
	resp, err := client.Get("http://source.invalid/subscription")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || string(data) != "proxied" {
		t.Fatalf("HTTPS proxy status %s body %q: %v", resp.Status, data, err)
	}
}

func TestUnitRouteFetchTransportSOCKS(t *testing.T) {
	for _, scheme := range []string{"socks5", "socks5h"} {
		t.Run(scheme, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			served := make(chan error, 1)
			go func() { served <- serveSOCKSFixture(listener) }()
			fetch := fixtureFetcher(t, scheme+"://"+listener.Addr().String())
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			data, err := fetch.Get(ctx, "http://source.invalid/subscription", store.FetchConfig{Mode: "route", Route: "fixture"}, 32)
			if err != nil || string(data) != "proxied" {
				t.Fatalf("SOCKS body %q: %v", data, err)
			}
			if err := <-served; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func fixtureFetcher(t *testing.T, proxyURL string) Fetcher {
	t.Helper()
	paths, err := store.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	config, err := store.OpenRoot(paths.ConfigDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer config.Close()
	routes := fmt.Sprintf("schema_version: v1\nroutes: [{name: fixture, type: external, proxy_url: %q}]\n", proxyURL)
	if err := config.WriteFileAtomic(store.RoutesFile, []byte(routes), store.PrivateFileMode); err != nil {
		t.Fatal(err)
	}
	return Fetcher{Paths: paths}
}

func serveSOCKSFixture(listener net.Listener) error {
	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	var greeting [3]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil {
		return err
	}
	if greeting != [3]byte{5, 1, 0} {
		return fmt.Errorf("unexpected SOCKS greeting %v", greeting)
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return err
	}
	var request [5]byte
	if _, err := io.ReadFull(conn, request[:]); err != nil {
		return err
	}
	if request != [5]byte{5, 1, 0, 3, byte(len("source.invalid"))} {
		return fmt.Errorf("expected a domain-name SOCKS CONNECT, got %v", request)
	}
	address := make([]byte, int(request[4])+2)
	if _, err := io.ReadFull(conn, address); err != nil {
		return err
	}
	if string(address) != "source.invalid\x00\x50" {
		return fmt.Errorf("unexpected SOCKS destination %q", address)
	}
	if _, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80}); err != nil {
		return err
	}
	inner, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return err
	}
	defer inner.Body.Close()
	if inner.URL.Path != "/subscription" {
		return fmt.Errorf("unexpected tunneled request %q", inner.URL.Path)
	}
	_, err = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxied")
	return err
}
