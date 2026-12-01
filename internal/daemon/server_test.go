package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitDaemonSelectConfigLockCancellation(t *testing.T) {
	for _, source := range []string{"request", "daemon_stop"} {
		t.Run(source, func(t *testing.T) {
			s, _ := unitServer(t)
			s.shutdown.streamCancel = func() {}
			s.shutdown.probeDispatchCancel = func() {}
			s.shutdown.requested = make(chan struct{})
			lock, err := s.paths.LockConfig(true)
			us1Must(t, err)
			defer lock.Close()
			us1WriteYAML(t, lock.Root(), store.RoutesFile, route.File{
				SchemaVersion: store.SchemaVersion,
				Routes:        []route.Route{{Name: "pending", Type: route.External, ProxyURL: "http://127.0.0.1:1234"}},
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req := httptest.NewRequestWithContext(ctx, http.MethodPut, "/v1/groups/pending/select", strings.NewReader(`{"node":"fixture::node"}`))
			req.SetPathValue("route", "pending")
			out := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.handleSelect(out, req)
			}()
			until := time.Now().Add(time.Second)
			for s.runtimeMu.TryLock() {
				s.runtimeMu.Unlock()
				if time.Now().After(until) {
					t.Fatal("select did not enter the mutation while the config lock was held")
				}
				time.Sleep(time.Millisecond)
			}
			if source == "request" {
				cancel()
			} else {
				stop := httptest.NewRecorder()
				s.handleStopDaemon(stop, httptest.NewRequest(http.MethodPost, "/v1/daemon/stop", strings.NewReader(`{}`)))
				if stop.Code != http.StatusOK {
					t.Fatalf("daemon stop returned %d", stop.Code)
				}
			}
			settled := make(chan struct{})
			go func() {
				s.shutdown.mutatingWG.Wait()
				close(settled)
			}()
			select {
			case <-settled:
			case <-time.After(time.Second):
				t.Fatal("canceled select kept the daemon waiting on the offline writer")
			}
			<-done
			var reply us1RPC
			us1Must(t, json.Unmarshal(out.Body.Bytes(), &reply))
			if out.Code != 499 || reply.Error == nil || reply.Error.Code != "request_canceled" {
				t.Fatalf("select returned %d %s", out.Code, out.Body)
			}
		})
	}
}

type blockedResponse struct {
	*httptest.ResponseRecorder
	writing  chan struct{}
	resume   chan struct{}
	deadline time.Time
}

func (w *blockedResponse) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func (w *blockedResponse) Write(data []byte) (int, error) {
	close(w.writing)
	<-w.resume
	return w.ResponseRecorder.Write(data)
}

func TestUnitDaemonMutationReleasesRuntimeBeforeSlowResponse(t *testing.T) {
	s, _ := unitServer(t)
	blocked := &blockedResponse{ResponseRecorder: httptest.NewRecorder(), writing: make(chan struct{}), resume: make(chan struct{})}
	defer close(blocked.resume)
	req := httptest.NewRequest(http.MethodPost, "/v1/apply", nil)
	done := make(chan struct{})
	when := time.Now()
	go func() {
		defer close(done)
		s.mutation(blocked, req, func(context.Context) (any, error) { return "completed", nil })
	}()
	select {
	case <-blocked.writing:
	case <-time.After(time.Second):
		t.Fatal("mutation did not start writing a response")
	}
	if blocked.deadline.Before(when.Add(10*time.Second)) || blocked.deadline.After(time.Now().Add(10*time.Second)) {
		t.Fatalf("invalid response write deadline %s", blocked.deadline)
	}
	settled := make(chan struct{})
	go func() {
		s.shutdown.mutatingWG.Wait()
		close(settled)
	}()
	select {
	case <-settled:
	case <-time.After(time.Second):
		t.Fatal("slow response stalled the mutation wait group")
	}
	next := make(chan int, 1)
	go func() {
		out := httptest.NewRecorder()
		s.mutation(out, httptest.NewRequest(http.MethodPost, "/v1/apply", nil), func(context.Context) (any, error) { return "next", nil })
		next <- out.Code
	}()
	select {
	case status := <-next:
		if status != http.StatusOK {
			t.Fatalf("concurrent mutation returned %d", status)
		}
	case <-time.After(time.Second):
		t.Fatal("slow response kept runtimeMu locked")
	}
	t.Cleanup(func() { <-done })
}

func TestUnitDaemonRouteProjectionsRejectInvalidExternalURL(t *testing.T) {
	s, _ := unitServer(t)
	config, err := store.OpenRoot(s.paths.ConfigDir, true)
	us1Must(t, err)
	defer config.Close()
	opaque, err := store.NewCoreSecret()
	us1Must(t, err)
	withUserinfo := url.URL{Scheme: "http", Host: "127.0.0.1:32109", User: url.UserPassword("fixture-user", opaque)}
	withQuery := url.URL{Scheme: "socks5", Host: "127.0.0.1:32109", RawQuery: url.Values{"token": {opaque}}.Encode()}
	for _, target := range []*url.URL{&withUserinfo, &withQuery} {
		us1WriteYAML(t, config, store.RoutesFile, route.File{
			SchemaVersion: store.SchemaVersion,
			Routes:        []route.Route{{Name: "external", Type: route.External, ProxyURL: target.String()}},
		})
		for endpoint, handler := range map[string]http.HandlerFunc{"/v1/routes": s.handleRoutes, "/v1/status": s.handleStatus} {
			out := httptest.NewRecorder()
			handler(out, httptest.NewRequest(http.MethodGet, endpoint, nil))
			if strings.Contains(out.Body.String(), opaque) || strings.Contains(out.Body.String(), "fixture-user") {
				t.Fatalf("%s exposed an invalid external endpoint", endpoint)
			}
			var reply us1RPC
			us1Must(t, json.Unmarshal(out.Body.Bytes(), &reply))
			if out.Code != http.StatusUnprocessableEntity || reply.Error == nil || reply.Error.Code != "validation_failed" {
				t.Fatalf("%s returned %d %s", endpoint, out.Code, out.Body)
			}
		}
	}
}
