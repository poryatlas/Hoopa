package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitCoreControllerRequests(t *testing.T) {
	secret, err := store.NewCoreSecret()
	if err != nil {
		t.Fatal(err)
	}
	expected := platform.ProcessIdentity{CoreIdentity: route.CoreIdentity{PID: 101, Starttime: 302}}
	const group = "hoopa-route::group/one"
	const config = "rules: ['MATCH,DIRECT']\n"
	var redirectHits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer "+secret {
			t.Error("missing controller authentication")
		}
		switch req.Method + " " + req.URL.EscapedPath() {
		case "GET /version":
			_, _ = io.WriteString(w, `{"version":"fixture-version","meta":true}`)
		case "PUT /configs":
			var body map[string]string
			if req.URL.Query().Get("force") != "true" || json.NewDecoder(req.Body).Decode(&body) != nil ||
				len(body) != 1 || body["payload"] != config {
				t.Error("reload must send force=true and the verified YAML payload")
			}
			w.WriteHeader(http.StatusNoContent)
		case "GET /proxies/hoopa-route::group%2Fone":
			_, _ = io.WriteString(w, `{"now":"sub-a::node","all":["sub-a::node"],"type":"Selector"}`)
		case "PUT /proxies/hoopa-route::group%2Fone":
			var body map[string]string
			if json.NewDecoder(req.Body).Decode(&body) != nil || len(body) != 1 || body["name"] != "sub-a::node" {
				t.Error("unexpected selector update payload")
			}
			w.WriteHeader(http.StatusNoContent)
		case "GET /proxies/redirect":
			http.Redirect(w, req, "/redirect-target", http.StatusFound)
		case "GET /redirect-target":
			redirectHits.Add(1)
		default:
			t.Errorf("unexpected controller request: %s %s", req.Method, req.URL.EscapedPath())
			http.NotFound(w, req)
		}
	}))
	defer server.Close()

	var verified atomic.Int32
	client, err := NewClient(strings.TrimPrefix(server.URL, "http://"), secret, expected, ClientOptions{
		DisableKeepAlives: true,
		VerifyPeer: func(_ context.Context, _ net.Conn, id platform.ProcessIdentity) error {
			if id != expected {
				t.Error("unexpected expected peer identity")
			}
			verified.Add(1)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	if client.http.Transport.(*http.Transport).Proxy != nil {
		t.Fatal("controller transport uses an ambient proxy")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if got, err := client.Version(ctx); err != nil || got != "fixture-version" {
		t.Fatalf("version reply: %q %v", got, err)
	}
	if result, err := client.Reload(ctx, []byte(config)); err != nil || !result.WroteAnyByte ||
		!result.ResponseReceived || result.StatusCode != http.StatusNoContent {
		t.Fatalf("reload receipt: %+v %v", result, err)
	}
	if got, err := client.GetGroup(ctx, group); err != nil || got.Now != "sub-a::node" || len(got.All) != 1 {
		t.Fatalf("selector reply: %+v %v", got, err)
	}
	if result, err := client.PutGroup(ctx, group, "sub-a::node"); err != nil ||
		!result.WroteAnyByte || !result.ResponseReceived {
		t.Fatalf("selector update receipt: %+v %v", result, err)
	}
	if _, err := client.GetGroup(ctx, "redirect"); err == nil || redirectHits.Load() != 0 {
		t.Fatalf("unexpected redirect behavior: %v, follow-up requests %d", err, redirectHits.Load())
	}
	if count := verified.Load(); count != 5 {
		t.Fatalf("expected fresh peer verification per request, got %d", count)
	}
}

func TestUnitCoreControllerWriteLatch(t *testing.T) {
	t.Run("peer_rejection_writes_zero_bytes", func(t *testing.T) {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		result := make(chan error, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				result <- err
				return
			}
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			n, err := conn.Read(make([]byte, 1))
			if n != 0 {
				err = errors.New("unverified peer received request data")
			}
			result <- err
		}()

		client, err := NewClient(listener.Addr().String(), "fixture", platform.ProcessIdentity{}, ClientOptions{
			VerifyPeer: func(context.Context, net.Conn, platform.ProcessIdentity) error {
				return errors.New("rejected peer")
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer client.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		got, err := client.PutGroup(ctx, "fixture-group", "fixture-node")
		if err == nil || got.WroteAnyByte || got.ResponseReceived {
			t.Fatalf("rejected dial reported a dispatched write: %+v %v", got, err)
		}
		if err := <-result; !errors.Is(err, io.EOF) {
			t.Fatalf("expected proof of zero bytes and closed connection, got %v", err)
		}
	})

	t.Run("disconnected_after_dispatch", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
		}))
		defer server.Close()
		client, err := NewClient(strings.TrimPrefix(server.URL, "http://"), "fixture", platform.ProcessIdentity{}, ClientOptions{
			DisableKeepAlives: true,
			VerifyPeer:        func(context.Context, net.Conn, platform.ProcessIdentity) error { return nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer client.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		got, err := client.PutGroup(ctx, "fixture-group", "fixture-node")
		if err == nil || !got.WroteAnyByte || got.ResponseReceived {
			t.Fatalf("lost response did not preserve the write latch: %+v %v", got, err)
		}
	})
}

func TestUnitCoreControllerProbeDelayClassification(t *testing.T) {
	pid := os.Getpid()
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
	identity := platform.ProcessIdentity{
		CoreIdentity: route.CoreIdentity{BootID: boot, PID: pid, Starttime: start},
		UID:          os.Geteuid(), ExeDev: dev, ExeIno: ino,
	}
	const invalidProbe = "Mihomo returned an invalid probe result"
	for _, tc := range []struct {
		name          string
		status        int
		body, wantErr string
		targetFailed  bool
	}{
		{"gateway_timeout", 504, "", "timeout", true},
		{"request_timeout", 408, "", "timeout", true},
		{"service_unavailable", 503, "", "Mihomo probe returned HTTP 503", true},
		{"timeout_envelope", 500, `{"message":"Timeout"}`, "Mihomo probe returned HTTP 500", true},
		{"mihomo_delay_error", 500, `{"message":"An error occurred in the delay test"}`, "Mihomo probe returned HTTP 500", true},
		{"io_timeout", 502, `{"message":"dial tcp: i/o timeout"}`, "Mihomo probe returned HTTP 502", true},
		{"deadline_exceeded", 502, `{"message":"context deadline exceeded"}`, "Mihomo probe returned HTTP 502", true},
		{"unrelated_http_error", 500, `{"message":"Internal Server Error"}`, "Mihomo probe returned HTTP 500", false},
		{"untrusted_auth_error", 401, `{"message":"Timeout"}`, "Mihomo probe returned HTTP 401", false},
		{"malformed_timeout_envelope", 500, `{"message":"Timeout"`, "Mihomo probe returned HTTP 500", false},
		{"trailing_timeout_envelope", 500, `{"message":"Timeout"} garbage`, "Mihomo probe returned HTTP 500", false},
		{"malformed_delay", 200, `{"delay":`, invalidProbe, false},
		{"trailing_delay", 200, `{"delay":0} garbage`, invalidProbe, false},
		{"missing_delay", 200, `{"message":"Timeout"}`, invalidProbe, false},
		{"negative_delay", 200, `{"delay":-1}`, invalidProbe, false},
		{"zero_delay", 200, `{"delay":0}`, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			controller := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer controller.Close()
			client, err := NewProbeClient(CoreRuntimeState{
				ProcessIdentity: identity, ControllerListen: controller.Listener.Addr().String(),
			}, "fixture", ClientOptions{
				VerifyPeer: func(context.Context, net.Conn, platform.ProcessIdentity) error { return nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			result, err := client.Delay(ctx, "node", "https://target.example/204", 500, nil)
			if !result.ResponseReceived || result.StatusCode != tc.status {
				t.Fatalf("probe receipt = %+v, err = %v", result, err)
			}
			if tc.wantErr == "" {
				if err != nil || result.DelayMS == nil || *result.DelayMS != 0 {
					t.Fatalf("zero delay probe = %+v, err = %v", result, err)
				}
				return
			}
			if err == nil || err.Error() != tc.wantErr || errors.Is(err, ErrProbeTargetTimeout) != tc.targetFailed || result.DelayMS != nil {
				t.Fatalf("probe = %+v, err = %v, want %q (target failure = %t)", result, err, tc.wantErr, tc.targetFailed)
			}
		})
	}
}
