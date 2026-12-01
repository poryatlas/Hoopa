package daemon

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestUnitDaemonSelectorUnconfirmedWriteStaysTainted(t *testing.T) {
	s, boot := unitServer(t)
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer server.Close()
	start, err := platform.ProcessStarttime(os.Getpid())
	us1Must(t, err)
	dev, ino, err := platform.ProcessExeIdentity(os.Getpid())
	us1Must(t, err)
	runtime := &core.CoreRuntimeState{
		ProcessIdentity: platform.ProcessIdentity{
			CoreIdentity: route.CoreIdentity{BootID: boot, PID: os.Getpid(), Starttime: start},
			UID:          os.Geteuid(), ExeDev: dev, ExeIno: ino,
		},
		ControllerListen: strings.TrimPrefix(server.URL, "http://"),
	}
	secret, err := store.NewCoreSecret()
	us1Must(t, err)
	client, err := runtime.NewClient(secret, platform.VerifyTCPPeer)
	us1Must(t, err)
	defer client.CloseIdleConnections()
	r := store.SnapshotRoute{Name: "fixture", GroupName: "hoopa-route::fixture"}
	for i := range 2 {
		err := s.putSelector(context.Background(), runtime, client, r, "fixture::second")
		var info *store.ErrorInfo
		if !errors.As(err, &info) || info.Code != "route_unavailable" || info.Details["reason"] != "selector_write_unconfirmed" {
			t.Fatalf("unexpected selector guard response: %v", err)
		}
		if i == 0 && (info.Details["disk_replaced"] != false || info.Details["selection_synced"] != false) {
			t.Fatalf("unconfirmed selector write lacks settlement details: %+v", info.Details)
		}
	}
	taint, err := route.ReadSelectorTaint(s.state)
	us1Must(t, err)
	if calls.Load() != 1 || taint == nil || taint.CoreIdentity != runtime.CoreIdentity ||
		len(taint.TaintedGroups) != 1 || taint.TaintedGroups[0] != r.GroupName {
		t.Fatalf("guard dispatched %d times and persisted %+v", calls.Load(), taint)
	}
}
