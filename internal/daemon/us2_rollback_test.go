package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const (
	us2First  = "fixture::first"
	us2Second = "fixture::second"
	us2Last   = "/v1/apply/last"
)

func TestUS2IdempotentApplyAndVerifiedRollback(t *testing.T) {
	cli := us1BuildCLI(t)
	for _, tc := range []struct {
		name string
		run  func(*testing.T, string)
	}{
		{"01_pre_activation", us2PreActivation},
		{"02_idempotence_and_durability", us2Idempotence},
		{"03_activation_failures", us2ActivationFailures},
		{"04_corrupt_lkg", us2CorruptLKG},
		{"05_isolation", us2Isolation},
		{"06_no_lkg", us2NoLKG},
		{"07_recovery_admission", us2RecoveryAdmission},
		{"08_re_adoption", us2ReAdoption},
		{"09_xdg_cache_wipe", us2CacheWipe},
		{"10_disconnected_client", us2DisconnectedClient},
		{"11_dryrun_shutdown", us2DryRunShutdown},
		{"12_history_and_startup", us2HistoryAndStartup},
	} {
		t.Run(tc.name, func(t *testing.T) { tc.run(t, cli) })
	}
}

type us2Fixture struct {
	*us1Fixture
	a, b route.Route
}

func us2New(t *testing.T, cli string) *us2Fixture {
	t.Helper()
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	us1Must(t, err)
	return us2Open(t, home, paths, cli)
}

func us2Open(t *testing.T, home string, paths store.Paths, cli string) *us2Fixture {
	t.Helper()
	f := &us2Fixture{us1Fixture: us1OpenFixture(t, home, paths, cli)}
	ports := us1Ports(t, 4)
	f.cfg.Core.ControllerListen, f.cfg.Daemon.Listen = us1Addr(ports)
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	f.a = us1Route("a", route.Pinned, "127.0.0.1", ports[2], us2First, us2Second)
	f.b = us1Route("b", route.Pinned, "127.0.0.1", ports[3], us2First, us2Second)
	f.routes(f.a, f.b)
	f.cacheProxies("", []map[string]any{
		{"name": "first", "type": "http", "server": "127.0.0.1", "port": 10000},
		{"name": "second", "type": "http", "server": "127.0.0.1", "port": 10001},
	})
	t.Cleanup(func() {
		if t.Failed() {
			if logs, err := f.state.ReadFile("logs/mihomo.log"); err == nil && len(logs) != 0 {
				t.Logf("Mihomo log:\n%s", logs)
			}
		}
	})
	return f
}

func (f *us2Fixture) stateData() store.RuntimeState {
	f.t.Helper()
	state, err := store.ReadRuntimeState(f.state, f.paths.ConfigDir)
	us1Must(f.t, err)
	return state
}

func (f *us2Fixture) read(name string) []byte {
	f.t.Helper()
	data, err := f.state.ReadFile(name)
	us1Must(f.t, err)
	return data
}

func (f *us2Fixture) absent(name string) {
	f.t.Helper()
	if _, err := f.state.ReadFile(name); !errors.Is(err, fs.ErrNotExist) {
		f.t.Fatalf("expected %s to be absent: %v", name, err)
	}
}

func (f *us2Fixture) wal() *store.ApplyTransaction {
	f.t.Helper()
	tx, err := store.ReadApplyTransaction(f.state)
	us1Must(f.t, err)
	if tx == nil {
		f.t.Fatal("expected an apply transaction")
	}
	return tx
}

func (f *us2Fixture) receipt(operation, outcome string, starts, reloads int) store.ApplyLastRecord {
	f.t.Helper()
	result := f.api(http.MethodGet, us2Last, nil, http.StatusOK)
	var body struct {
		HasRecord bool                  `json:"has_record"`
		Record    store.ApplyLastRecord `json:"record"`
	}
	us1Must(f.t, json.Unmarshal(result.Data, &body))
	r := body.Record
	if !body.HasRecord || r.TxID == "" || r.CompletedAt.IsZero() || r.ClosedListeners == nil || r.FallbackNotices == nil ||
		r.Operation != operation || r.Outcome != outcome || r.Starts != starts || r.Reloads != reloads {
		f.t.Fatalf("unexpected receipt: %s; want %s %s (%d starts, %d reloads)", result.Data, operation, outcome, starts, reloads)
	}
	durable, err := store.CanonicalJSON(r)
	us1Must(f.t, err)
	if !bytes.Equal(durable, f.read(store.ApplyLastFile)) {
		f.t.Fatalf("API receipt differs from disk: %s", durable)
	}
	return r
}

func (f *us2Fixture) apiError(method, path string, body any, status int, code string, exit int) *store.ErrorInfo {
	f.t.Helper()
	result := f.api(method, path, body, status)
	if result.Error == nil || result.Error.Code != code || result.Error.ExitCode != exit {
		f.t.Fatalf("%s %s: error %+v, want %s exit %d", method, path, result.Error, code, exit)
	}
	return result.Error
}

func (f *us2Fixture) selectNode(name, node string, status int) us1RPC {
	f.t.Helper()
	return f.api(http.MethodPut, "/v1/groups/"+name+"/select", map[string]string{"node": node}, status)
}

func (f *us2Fixture) listeners(expectedPID int, routes ...route.Route) {
	f.t.Helper()
	record := f.record()
	if record.PID != expectedPID {
		f.t.Fatalf("PID %d, want %d", record.PID, expectedPID)
	}
	for _, r := range routes {
		endpoint := store.Endpoint{Protocol: "tcp", Host: r.ListenHost, Port: r.ListenPort}
		owned, err := ownsListener(context.Background(), record, endpoint)
		us1Must(f.t, err)
		if !owned {
			f.t.Fatalf("core PID %d does not own %s", record.PID, us1RouteURL(r))
		}
	}
}

func (f *us2Fixture) stopPID() {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	fd, err := core.OpenManagedPidfd(ctx, *f.record())
	us1Must(f.t, err)
	defer unix.Close(fd)
	us1Must(f.t, core.StopVerified(ctx, fd))
	_, err = core.WaitLogSinkDrained(ctx, f.state)
	us1Must(f.t, err)
}

func (f *us2Fixture) pending(mode, previous string, prior bool) store.ApplyTransaction {
	f.t.Helper()
	id, err := transactionID()
	us1Must(f.t, err)
	boot, err := platform.BootID()
	us1Must(f.t, err)
	tx := store.ApplyTransaction{
		TxID: id, State: "applying", Operation: "apply", ExecMode: mode, BootID: boot, StartedAt: time.Now().UTC(),
		PreviousLKGID: previous, CandidateSnapshotID: previous, PriorCoreRunning: prior,
		AffectedRoutes: []string{f.a.Name, f.b.Name}, CandidateRouteNames: []string{f.a.Name, f.b.Name},
	}
	if previous != "" {
		bundle, err := store.ReadSnapshot(f.state, previous)
		us1Must(f.t, err)
		tx.PriorEndpoints = manifestEndpoints(bundle.Manifest)
	}
	return tx
}

func (f *us2Fixture) geoData(domain string) string {
	f.t.Helper()
	f.a.Type = route.RuleRouted
	f.routes(f.a, f.b)
	us1Must(f.t, f.input.WriteFileAtomic("routing.yaml", []byte("schema_version: v1\nblacklist: [{type: geosite, value: cn}]\n"), store.PrivateFileMode))
	geo, err := f.cache.MkdirAll("geodata")
	us1Must(f.t, err)
	defer geo.Close()
	field := func(tag byte, data []byte) []byte {
		return append(binary.AppendUvarint([]byte{tag}, uint64(len(data))), data...)
	}
	item := append([]byte{8, 2}, field(0x12, []byte(domain))...)
	entry := append(field(0x0a, []byte("CN")), field(0x12, item)...)
	data := field(0x0a, entry)
	us1Must(f.t, geo.WriteFileAtomic("geosite.dat", data, store.PrivateFileMode))
	return store.SHA256Hex(data)
}

func (f *us2Fixture) occupy() net.Listener {
	f.t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	us1Must(f.t, err)
	f.t.Cleanup(func() { _ = l.Close() })
	return l
}

func us2Port(l net.Listener) uint16 { return l.Addr().(*net.TCPAddr).AddrPort().Port() }

func (f *us2Fixture) assertForeign(l net.Listener) {
	f.t.Helper()
	busy, err := platform.TCPListenConflict(l.Addr().(*net.TCPAddr).AddrPort())
	us1Must(f.t, err)
	if !busy {
		f.t.Fatal("foreign listener was disturbed")
	}
}

func (f *us2Fixture) assertAbsentEndpoint(r route.Route) {
	f.t.Helper()
	busy, err := busyEndpoint(context.Background(), []store.Endpoint{{Protocol: "tcp", Host: r.ListenHost, Port: r.ListenPort}}, false)
	us1Must(f.t, err)
	if busy {
		f.t.Fatalf("managed endpoint still bound: %s", us1RouteURL(r))
	}
}

func (f *us2Fixture) assertCoreExited(record *core.CoreRuntimeState) {
	f.t.Helper()
	fd, err := platform.OpenVerifiedPidfd(record.ProcessIdentity)
	if err == nil {
		unix.Close(fd)
	}
	if !core.IsStaleProcess(err) {
		f.t.Fatalf("previous core is still running or could not be verified: %v", err)
	}
}

func (f *us2Fixture) configureRollbackUpstreams() string {
	f.t.Helper()
	t := f.t
	origin, directHits := us1Origin(t, "127.0.0.1", "unexpected-direct-exit")
	f.subscription("", map[string]*us1Upstream{
		"first": us1MockProxy(t, "verified-lkg-exit"), "second": us1MockProxy(t, "uncommitted-candidate-exit"),
	})
	t.Cleanup(func() {
		if directHits.Load() != 0 {
			t.Error("rollback leaked pinned traffic directly to the origin")
		}
	})
	return origin.URL
}

type us2HeldReload struct {
	net.Conn
	reader *bufio.Reader
	tail   []byte
}

// Hold the last byte of an accepted request inside Mihomo's controller. The
// interim response confirms the handler is waiting for the candidate body.
func us2HoldReload(ctx context.Context, runtime *core.CoreRuntimeState, secret string, config []byte) (held *us2HeldReload, err error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	body, err := json.Marshal(map[string]string{"payload": string(config)})
	if err != nil {
		return nil, err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", runtime.ControllerListen)
	if err != nil {
		return nil, err
	}
	defer func() {
		if held == nil {
			_ = conn.Close()
		}
	}()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if err := platform.VerifyTCPPeer(ctx, conn, runtime.ProcessIdentity); err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(conn, "PUT /configs?force=true HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n", runtime.ControllerListen, secret, len(body)); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPut})
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusContinue {
		return nil, fmt.Errorf("Mihomo did not accept the pending PUT: HTTP %d", response.StatusCode)
	}
	if _, err := conn.Write(body[:len(body)-1]); err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return &us2HeldReload{Conn: conn, reader: reader, tail: body[len(body)-1:]}, nil
}

func (held *us2HeldReload) assertDiscarded(t *testing.T) {
	t.Helper()
	us1Must(t, held.SetDeadline(time.Now().Add(time.Second)))
	_, _ = held.Write(held.tail)
	response, err := http.ReadResponse(held.reader, &http.Request{Method: http.MethodPut})
	if err == nil {
		response.Body.Close()
		t.Fatalf("old candidate PUT still reached a controller: HTTP %d", response.StatusCode)
	}
	var networkErr net.Error
	if errors.As(err, &networkErr) && networkErr.Timeout() {
		t.Fatalf("old candidate PUT stayed outstanding after recovery: %v", err)
	}
}

type us2Fault struct {
	file     string
	op       stateFileOperation
	after    bool
	skip     int32
	matches  atomic.Int32
	injected atomic.Bool
}

func (fault *us2Fault) run(name string, op stateFileOperation, perform func() error) error {
	if name != fault.file || op != fault.op || fault.matches.Add(1) != fault.skip+1 {
		return perform()
	}
	fault.injected.Store(true)
	if !fault.after {
		return unix.ENOSPC
	}
	if err := perform(); err != nil {
		return err
	}
	return &store.ErrDirSyncUnconfirmed{Dir: "state", Err: unix.EIO}
}

type us2Metrics struct {
	fault         atomic.Pointer[us2Fault]
	walWrites     atomic.Int32
	stateSyncs    atomic.Int32
	receiptSyncs  atomic.Int32
	receiptWrites atomic.Int32
	unlinks       atomic.Int32
	selectorPuts  atomic.Int32
	starts        atomic.Int32
	reloads       atomic.Int32
}

func (m *us2Metrics) options() Options {
	return Options{
		stateIO: func(name string, op stateFileOperation, perform func() error) error {
			switch {
			case name == store.ApplyTxFile && op == stateWrite:
				m.walWrites.Add(1)
			case name == store.ApplyTxFile && op == stateRemove:
				m.unlinks.Add(1)
			case name == store.ApplyLastFile && op == stateWrite:
				m.receiptWrites.Add(1)
			case name == store.ApplyLastFile && op == stateSync:
				m.receiptSyncs.Add(1)
			case name == "." && op == stateSync:
				m.stateSyncs.Add(1)
			}
			if fault := m.fault.Load(); fault != nil {
				return fault.run(name, op, perform)
			}
			return perform()
		},
		putSelector: func(ctx context.Context, client *core.Client, group, node string) (core.MutationResult, error) {
			m.selectorPuts.Add(1)
			return client.PutGroup(ctx, group, node)
		},
		reload: func(ctx context.Context, client *core.Client, data []byte) (core.MutationResult, error) {
			m.reloads.Add(1)
			return client.Reload(ctx, data)
		},
		beforeLaunch: func(context.Context) { m.starts.Add(1) },
	}
}

func us2Paused() (entered <-chan struct{}, resume func(), pause func(context.Context)) {
	arrived, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	return arrived, func() { once.Do(func() { close(release) }) }, func(ctx context.Context) {
		close(arrived)
		select {
		case <-release:
		case <-ctx.Done():
		}
	}
}

func us2Await(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(8 * time.Second):
		t.Fatal("operation did not reach the expected boundary")
	}
}

type us2Response struct {
	status int
	reply  us1RPC
	err    error
}

func (f *us2Fixture) asyncApply(ctx context.Context, body any) <-chan us2Response {
	done := make(chan us2Response, 1)
	go func() {
		r, err := f.request(ctx, http.MethodPost, "/v1/apply", body)
		if err != nil {
			done <- us2Response{err: err}
			return
		}
		defer r.Body.Close()
		var reply us1RPC
		err = json.NewDecoder(r.Body).Decode(&reply)
		done <- us2Response{status: r.StatusCode, reply: reply, err: err}
	}()
	return done
}

func us2AwaitResponse(t *testing.T, done <-chan us2Response) us2Response {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(12 * time.Second):
		t.Fatal("apply did not complete")
		return us2Response{}
	}
}

func us2PreActivation(t *testing.T, cli string) {
	f := us2New(t, cli)
	f.a.Type = route.RuleRouted
	f.routes(f.a, f.b)
	var metrics us2Metrics
	opts := metrics.options()
	var validations atomic.Int32
	opts.ValidateExec = func(ctx context.Context, dir, cfg, bin *os.File) ([]byte, error) {
		validations.Add(1)
		return core.RunMihomoValidation(ctx, dir, cfg, bin)
	}
	f.startWithOptions(opts)
	first := f.apply(1, 0)
	metrics.starts.Store(0)
	metrics.reloads.Store(0)
	pid := f.record().PID
	state := f.read(store.RuntimeStateFile)
	var hits atomic.Int32
	spy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer spy.Close()
	t.Setenv("HTTP_PROXY", spy.URL)
	t.Setenv("HTTPS_PROXY", spy.URL)
	t.Setenv("ALL_PROXY", spy.URL)
	input, err := f.input.ReadFile(store.RoutesFile)
	us1Must(t, err)
	geo, err := f.cache.MkdirAll("geodata")
	us1Must(t, err)
	defer geo.Close()
	geoPolicy := []byte("schema_version: v1\nblacklist: [{type: geosite, value: cn}]\n")
	for _, tc := range []struct {
		name string
		set  func()
	}{
		{"syntax", func() {
			us1Must(t, f.input.WriteFileAtomic(store.RoutesFile, []byte("routes: ["), store.PrivateFileMode))
		}},
		{"empty_pinned", func() { b := f.b; b.Filter.Include = []string{"^missing$"}; f.routes(f.a, b) }},
		{"empty_rule_routed", func() { a := f.a; a.Filter.Include = []string{"^missing$"}; f.routes(a, f.b) }},
		{"forbidden_override", func() {
			us1Must(t, f.input.WriteFileAtomic("override.yaml", []byte("dns: {}\n"), store.PrivateFileMode))
		}},
		{"missing_geodata", func() {
			us1Must(t, f.input.WriteFileAtomic("routing.yaml", geoPolicy, store.PrivateFileMode))
		}},
		{"corrupt_geodata", func() {
			us1Must(t, f.input.WriteFileAtomic("routing.yaml", geoPolicy, store.PrivateFileMode))
			us1Must(t, geo.WriteFileAtomic("geosite.dat", []byte("invalid protobuf"), store.PrivateFileMode))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.set()
			validations.Store(0)
			f.apiError(http.MethodPost, "/v1/apply", struct{}{}, 422, "validation_failed", 3)
			r := f.receipt("apply", "validation_failed", 0, 0)
			if r.SnapshotID != first.SnapshotID || !bytes.Equal(state, f.read(store.RuntimeStateFile)) || validations.Load() != 0 || hits.Load() != 0 {
				t.Fatalf("pre-activation rejection changed state or dispatched validation/network: %+v", r)
			}
			if starts, reloads := metrics.starts.Load(), metrics.reloads.Load(); starts != 0 || reloads != 0 {
				t.Fatalf("preflight dispatched %d starts and %d reloads", starts, reloads)
			}
			f.absent(store.ApplyTxFile)
			f.listeners(pid, f.a, f.b)
			us1Must(t, f.input.WriteFileAtomic(store.RoutesFile, input, store.PrivateFileMode))
			us1Must(t, removeFile(f.input, "override.yaml"))
			us1Must(t, removeFile(f.input, "routing.yaml"))
			us1Must(t, removeFile(geo, "geosite.dat"))
		})
	}
	sums := "snapshots/" + first.SnapshotID + "/sha256sums"
	save := f.read(sums)
	for _, stopped := range []bool{false, true} {
		if stopped {
			f.stopControl()
			f.stopPID()
			f.startWithOptions(opts)
			f.absent(core.RuntimeFile)
		}
		before := f.read(store.RuntimeStateFile)
		us1Must(t, f.state.WriteFileAtomic(sums, []byte("tampered\n"), store.PrivateFileMode))
		got := f.apiError(http.MethodPost, "/v1/rollback", struct{}{}, 422, "validation_failed", 3)
		if got.Details["reason"] != "lkg_snapshot_corrupt" || !bytes.Equal(before, f.read(store.RuntimeStateFile)) {
			t.Fatalf("corrupt LKG changed healthy/stopped state: %+v", got)
		}
		f.receipt("rollback", "validation_failed", 0, 0)
		if starts, reloads := metrics.starts.Load(), metrics.reloads.Load(); starts != 0 || reloads != 0 {
			t.Fatalf("corrupt LKG preflight dispatched %d starts and %d reloads", starts, reloads)
		}
		f.absent(store.ApplyTxFile)
		if !stopped {
			f.listeners(pid, f.a, f.b)
		}
		us1Must(t, f.state.WriteFileAtomic(sums, save, store.PrivateFileMode))
	}
}

func us2Idempotence(t *testing.T, cli string) {
	for _, tc := range []struct {
		name string
		run  func(*testing.T, string)
	}{
		{"noop_and_select_faults", us2SelectFaults},
		{"unconfirmed_selector", us2SelectorTaint},
		{"selector_freshness", us2SelectorFreshness},
		{"metadata_union", us2MetadataUnion},
		{"metadata_views_and_w2_failure", us2MetadataViews},
		{"partial_replay_and_wal_upgrade", us2PartialReplay},
		{"global_reload_reservations", us2ReloadReservations},
		{"disk_faults", us2DiskFaults},
		{"new_w1_cleanup_durability", us2W1Cleanup},
		{"replacement_w1_durability", us2ReplacementW1},
		{"reuse_and_legacy_geodata", us2ReuseAndLegacy},
		{"validated_binary_fd", us2ValidatedBinary},
		{"geodata_ab", us2GeoDataAB},
	} {
		t.Run(tc.name, func(t *testing.T) { tc.run(t, cli) })
	}
}

func us2SelectFaults(t *testing.T, cli string) {
	f := us2New(t, cli)
	var m us2Metrics
	f.startWithOptions(m.options())
	first := f.apply(1, 0)
	before, writes := f.read(store.RuntimeStateFile), m.walWrites.Load()
	if noop := f.apply(0, 0); noop.Action != "noop" || noop.Generation != first.Generation || !bytes.Equal(before, f.read(store.RuntimeStateFile)) || m.walWrites.Load() != writes {
		t.Fatalf("verified noop performed writes: %+v", noop)
	}
	prior := f.read(store.ApplyLastFile)
	for _, tc := range []struct {
		label, node   string
		after, synced bool
	}{
		{"A_to_A", us2First, false, true},
		{"A_to_B", us2Second, false, false},
		{"dirsync", us2Second, true, true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			fault := &us2Fault{file: selectionsFile, op: stateWrite, after: tc.after}
			m.fault.Store(fault)
			info := f.selectNode("a", tc.node, 500).Error
			m.fault.Store(nil)
			if info == nil || !fault.injected.Load() || info.Details["disk_replaced"] != tc.after ||
				info.Details["selection_synced"] != tc.synced || (info.Details["durability_unconfirmed"] == true) != tc.after {
				t.Fatalf("wrong select failure: %+v", info)
			}
			if !bytes.Equal(prior, f.read(store.ApplyLastFile)) || m.walWrites.Load() != writes || m.reloads.Load() != 0 {
				t.Fatal("standalone select changed the publication receipt, WAL, or YAML")
			}
		})
	}
	f.apply(0, 0)
	if m.stateSyncs.Load() == 0 {
		t.Fatal("post-rename select durability was not retried")
	}
}

func us2SelectorTaint(t *testing.T, cli string) {
	f := us2New(t, cli)
	var m us2Metrics
	opts := m.options()
	put := opts.putSelector
	var lose atomic.Bool
	delayed := make(chan func(context.Context) (core.MutationResult, error), 1)
	opts.putSelector = func(ctx context.Context, c *core.Client, group, node string) (core.MutationResult, error) {
		if !lose.Swap(false) {
			return put(ctx, c, group, node)
		}
		// Model a dispatched write whose effect outlives the client's
		// connection. The delayed action still uses the real core client.
		m.selectorPuts.Add(1)
		delayed <- func(ctx context.Context) (core.MutationResult, error) { return c.PutGroup(ctx, group, node) }
		return core.MutationResult{WroteAnyByte: true}, io.ErrUnexpectedEOF
	}
	f.startWithOptions(opts)
	f.apply(1, 0)
	old := f.record()
	lose.Store(true)
	for _, node := range []string{us2Second, us2First} {
		info := f.selectNode("a", node, 409).Error
		if info == nil || info.Details["reason"] != "selector_write_unconfirmed" || m.selectorPuts.Load() != 1 || m.reloads.Load() != 0 {
			t.Fatalf("selector taint did not block a conflicting write: %+v", info)
		}
	}
	taint, err := route.ReadSelectorTaint(f.state)
	us1Must(t, err)
	if taint == nil || taint.CoreIdentity != old.CoreIdentity || !slices.Equal(taint.TaintedGroups, []string{"hoopa-route::a"}) {
		t.Fatalf("taint lost process identity: %+v", taint)
	}
	f.absent(store.ApplyTxFile)
	f.cliJSON(6, "env", "resolve", "a")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	select {
	case finish := <-delayed:
		result, err := finish(ctx)
		us1Must(t, err)
		if !result.ResponseReceived {
			t.Fatal("delayed selector write never reached Mihomo")
		}
	default:
		t.Fatal("selector fault did not schedule its delayed write")
	}
	var group groupView
	us1Must(t, json.Unmarshal(f.api(http.MethodGet, "/v1/groups/a/nodes", nil, 200).Data, &group))
	if group.Now == nil || *group.Now != us2Second || group.SelectionSynced {
		t.Fatalf("late selector change was treated as synchronized: %+v", group)
	}
	f.apply(1, 0)
	f.absent(taintFile)
	if f.record().PID == old.PID {
		t.Fatal("apply reused a PID with an unconfirmed selector write")
	}
}

func us2SelectorFreshness(t *testing.T, cli string) {
	f := us2New(t, cli)
	var m us2Metrics
	var remainingReads, attempts atomic.Int32
	var edit atomic.Bool
	var repairWAL atomic.Pointer[store.ApplyTransaction]
	opts := m.options()
	put := opts.putSelector
	opts.getSelector = func(ctx context.Context, c *core.Client, group string) (core.Group, error) {
		if group == "hoopa-route::a" && remainingReads.Load() > 0 && remainingReads.Add(-1) >= 0 {
			return core.Group{}, io.ErrUnexpectedEOF
		}
		return c.GetGroup(ctx, group)
	}
	opts.putSelector = func(ctx context.Context, c *core.Client, group, node string) (core.MutationResult, error) {
		wal, err := store.ReadApplyTransaction(f.state)
		if err != nil {
			return core.MutationResult{}, err
		}
		if wal != nil {
			repairWAL.Store(wal)
		}
		return put(ctx, c, group, node)
	}
	opts.beforeApplyLock = func(ctx context.Context) {
		if !edit.Load() {
			return
		}
		attempts.Add(1)
		lock, err := f.paths.LockConfigContext(ctx, true)
		if err != nil {
			t.Error(err)
			return
		}
		defer lock.Close()
		data, err := lock.Root().ReadFile(store.RoutesFile)
		if err == nil {
			err = lock.Root().WriteFileAtomic(store.RoutesFile, append(data, []byte("# writer advanced the desired inputs\n")...), store.PrivateFileMode)
		}
		if err != nil {
			t.Error(err)
		}
	}
	f.startWithOptions(opts)
	initial := f.apply(1, 0)
	remainingReads.Store(2)
	if result := f.apply(0, 0); result.Action != "noop" || result.Generation <= initial.Generation {
		t.Fatalf("unreadable noop did not run durable repair: %+v", result)
	}
	wal := repairWAL.Load()
	if wal == nil || wal.ExecMode != "metadata_only" || !slices.Equal(wal.AffectedRoutes, []string{"a", "b"}) || m.selectorPuts.Load() != 1 {
		t.Fatalf("unreadable selection was repaired without a full metadata WAL: %+v", wal)
	}
	f.receipt("apply", "noop", 0, 0)
	before := us2FilterLiveTelemetry(f.paths.StateDir, us2StateTree(t, f.paths.StateDir))
	puts := m.selectorPuts.Load()
	edit.Store(true)
	remainingReads.Store(3)
	info := f.apiError(http.MethodPost, "/v1/apply", struct{}{}, 409, "generation_conflict", 1)
	edit.Store(false)
	if attempts.Load() != 3 || m.selectorPuts.Load() != puts || info.Details["attempts"] != float64(3) ||
		info.Details["reason"] != "concurrent_config_change" || !reflect.DeepEqual(before, us2FilterLiveTelemetry(f.paths.StateDir, us2StateTree(t, f.paths.StateDir))) {
		t.Fatalf("freshness exhaustion staged or dispatched an apply: %+v, attempts=%d", info, attempts.Load())
	}
	// A real persisted-vs-live divergence must pass the same freshness gate.
	m.fault.Store(&us2Fault{file: selectionsFile, op: stateWrite})
	f.selectNode("b", us2Second, 500)
	m.fault.Store(nil)
	before = us2FilterLiveTelemetry(f.paths.StateDir, us2StateTree(t, f.paths.StateDir))
	puts = m.selectorPuts.Load()
	edit.Store(true)
	f.apiError(http.MethodPost, "/v1/apply", struct{}{}, 409, "generation_conflict", 1)
	edit.Store(false)
	if attempts.Load() != 6 || m.selectorPuts.Load() != puts || !reflect.DeepEqual(before, us2FilterLiveTelemetry(f.paths.StateDir, us2StateTree(t, f.paths.StateDir))) {
		t.Fatal("diverged noop bypassed the three-attempt freshness gate")
	}
	m.fault.Store(&us2Fault{file: store.ApplyTxFile, op: stateWrite})
	f.apiError(http.MethodPost, "/v1/apply", struct{}{}, 500, "internal_error", 1)
	m.fault.Store(nil)
	if m.selectorPuts.Load() != puts {
		t.Fatal("failed W1 authorized selector replay")
	}
	f.absent(store.ApplyTxFile)
	f.apply(0, 0)
}

func us2FilterLiveTelemetry(stateDir string, tree map[string]string) map[string]string {
	out := make(map[string]string, len(tree))
	for k, v := range tree {
		base := filepath.Base(k)
		if k == stateDir ||
			(filepath.Dir(k) == stateDir && (base == "telemetry.db" ||
				base == "telemetry.db-wal" ||
				base == "telemetry.db-shm" ||
				base == "telemetry-ro.db" ||
				strings.HasPrefix(base, ".telemetry-ro."))) {
			continue
		}
		out[k] = v
	}
	return out
}

func us2StateTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries := map[string]string{}
	us1Must(t, filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && strings.HasPrefix(filepath.Base(name), ".telemetry-ro.") {
				return nil
			}
			return err
		}
		if filepath.Dir(name) == dir && strings.HasPrefix(d.Name(), ".telemetry-ro.") {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		key := fmt.Sprintf("%v/%d", info.Mode(), info.ModTime().UnixNano())
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(name)
			if err != nil {
				return err
			}
			key += "/" + store.SHA256Hex(data)
		}
		entries[name] = key
		return nil
	}))
	return entries
}

func us2MetadataUnion(t *testing.T, cli string) {
	for _, empty := range []bool{false, true} {
		name := "metadata_and_divergence"
		if empty {
			name = "empty_rejected_and_uncertain"
		}
		t.Run(name, func(t *testing.T) {
			f := us2New(t, cli)
			if empty {
				f.a.EmptyPolicy = "reject"
				f.a.Filter.Include = []string{"^missing$"}
				f.routes(f.a, f.b)
			}
			var m us2Metrics
			opts := m.options()
			var armed atomic.Bool
			var unreadable atomic.Int32
			var observed atomic.Pointer[store.ApplyTransaction]
			opts.getSelector = func(ctx context.Context, c *core.Client, group string) (core.Group, error) {
				if empty && group == "hoopa-route::b" && unreadable.Load() > 0 && unreadable.Add(-1) >= 0 {
					return core.Group{}, io.ErrUnexpectedEOF
				}
				return c.GetGroup(ctx, group)
			}
			opts.afterWAL = func(context.Context) {
				if !armed.Load() {
					return
				}
				tx, err := store.ReadApplyTransaction(f.state)
				if err != nil {
					t.Error(err)
				}
				observed.Store(tx)
			}
			f.startWithOptions(opts)
			first := f.apply(1, 0)
			pid := f.record().PID
			if empty {
				unreadable.Store(2)
			} else {
				m.fault.Store(&us2Fault{file: selectionsFile, op: stateWrite})
				f.selectNode("b", us2Second, 500)
				m.fault.Store(nil)
			}
			puts := m.selectorPuts.Load()
			armed.Store(true)
			f.a.NoProxy = []string{"changed.invalid"}
			f.routes(f.a, f.b)
			result := f.apply(0, 0)
			wal := observed.Load()
			if wal == nil || wal.ExecMode != "metadata_only" || !slices.Equal(wal.AffectedRoutes, []string{"a", "b"}) ||
				result.SnapshotID == first.SnapshotID || result.Action != "applied" || m.selectorPuts.Load()-puts != 1 {
				t.Fatalf("metadata scope lost a route or reloaded the core: WAL=%+v result=%+v", wal, result)
			}
			f.listeners(pid, f.a, f.b)
			f.receipt("apply", "applied", 0, 0)
		})
	}
}

func (f *us2Fixture) viewsInFlight() {
	f.t.Helper()
	info := f.apiError(http.MethodGet, "/v1/groups", nil, 409, "route_unavailable", 6)
	if info.Details["reason"] != "apply_in_progress" {
		f.t.Fatalf("unexpected groups gate: %+v", info)
	}
	for _, path := range []string{"/v1/routes", "/v1/status"} {
		var view struct {
			Routes []routeView `json:"routes"`
		}
		us1Must(f.t, json.Unmarshal(f.api(http.MethodGet, path, nil, 200).Data, &view))
		if len(view.Routes) != 2 {
			f.t.Fatalf("%s route count: %d", path, len(view.Routes))
		}
		for _, route := range view.Routes {
			if route.LiveNode != nil || route.SelectionSynced {
				f.t.Fatalf("%s exposed partial replay: %+v", path, route)
			}
		}
	}
}

func (f *us2Fixture) divergeBoth(m *us2Metrics) {
	f.t.Helper()
	for _, name := range []string{"a", "b"} {
		m.fault.Store(&us2Fault{file: selectionsFile, op: stateWrite})
		info := f.selectNode(name, us2Second, 500).Error
		if info == nil || info.Details["selection_synced"] != false {
			f.t.Fatalf("route %s failed to diverge: %+v", name, info)
		}
	}
	m.fault.Store(nil)
}

func us2MetadataViews(t *testing.T, cli string) {
	f := us2New(t, cli)
	var m us2Metrics
	var pauseNext atomic.Bool
	entered, resume, pause := us2Paused()
	defer resume()
	opts := m.options()
	put := opts.putSelector
	opts.putSelector = func(ctx context.Context, c *core.Client, group, node string) (core.MutationResult, error) {
		result, err := put(ctx, c, group, node)
		if group == "hoopa-route::a" && pauseNext.Swap(false) {
			pause(ctx)
		}
		return result, err
	}
	f.startWithOptions(opts)
	f.apply(1, 0)
	f.divergeBoth(&m)
	f.a.NoProxy = []string{"metadata.invalid"}
	f.routes(f.a, f.b)
	pauseNext.Store(true)
	m.fault.Store(&us2Fault{file: store.RuntimeStateFile, op: stateWrite})
	done := f.asyncApply(context.Background(), struct{}{})
	us2Await(t, entered)
	if tx := f.wal(); tx.ExecMode != "metadata_only" || !slices.Equal(tx.AffectedRoutes, []string{"a", "b"}) {
		t.Fatalf("two-route replay without full WAL: %+v", tx)
	}
	f.viewsInFlight()
	resume()
	result := us2AwaitResponse(t, done)
	if result.err != nil || result.status != 500 || result.reply.Error == nil || result.reply.Error.Code != "internal_error" || m.selectorPuts.Load() != 4 {
		t.Fatalf("expected W2 failure after both replays: %+v", result)
	}
	m.fault.Store(nil)
	f.viewsInFlight()
	f.receipt("apply", "rolled_back", 0, 0)
	f.absent(store.ApplyTxFile)
}

func us2PartialReplay(t *testing.T, cli string) {
	for _, after := range []bool{false, true} {
		name := "pre_rename_daemon_exit"
		if after {
			name = "post_rename_sync_retry"
		}
		t.Run(name, func(t *testing.T) {
			f := us2New(t, cli)
			var m us2Metrics
			var loseB atomic.Bool
			opts := m.options()
			put := opts.putSelector
			opts.putSelector = func(ctx context.Context, c *core.Client, group, node string) (core.MutationResult, error) {
				if group == "hoopa-route::b" && loseB.Swap(false) {
					// Leave route A replayed and B's write unresolved.
					return core.MutationResult{WroteAnyByte: true}, io.ErrUnexpectedEOF
				}
				return put(ctx, c, group, node)
			}
			f.startWithOptions(opts)
			first := f.apply(1, 0)
			old := f.record().PID
			f.divergeBoth(&m)
			loseB.Store(true)
			fault := &us2Fault{file: store.ApplyTxFile, op: stateWrite, skip: 1, after: after}
			m.fault.Store(fault)
			info := f.apiError(http.MethodPost, "/v1/apply", struct{}{}, 500, "internal_error", 1)
			if !fault.injected.Load() || m.reloads.Load() != 0 || m.starts.Load() != 1 || m.selectorPuts.Load() != 3 {
				t.Fatalf("WAL widening failure dispatched a global mutation: %+v", info)
			}
			f.listeners(old, f.a, f.b)
			wal := f.wal()
			wantMode := "metadata_only"
			if after {
				wantMode = "restart"
			}
			if wal.ExecMode != wantMode || !slices.Equal(wal.AffectedRoutes, []string{"a", "b"}) || !wal.PriorCoreRunning {
				t.Fatalf("incorrect WAL after escalation fault: %+v", wal)
			}
			m.fault.Store(nil)
			if after {
				if info.Details["reason"] != "tx_commit_durability_unconfirmed" {
					t.Fatalf("incorrect post-rename error: %+v", info)
				}
				syncFailure := &us2Fault{file: ".", op: stateSync}
				m.fault.Store(syncFailure)
				f.apiError(http.MethodGet, us2Last, nil, 500, "internal_error", 1)
				if !syncFailure.injected.Load() || m.starts.Load() != 1 || m.reloads.Load() != 0 {
					t.Fatal("unconfirmed WAL dispatched before the directory sync succeeded")
				}
				m.fault.Store(nil)
			} else {
				f.stopControl()
				for _, name := range []string{"a", "b"} {
					f.cliJSON(6, "env", "resolve", name)
					f.cliJSON(6, "run", name, "--", "/bin/true")
				}
				f.startWithOptions(opts)
			}
			r := f.receipt("apply", "rolled_back", 1, 0)
			if r.RecoveredOnStartup == after || r.SnapshotID != first.SnapshotID || f.record().PID == old {
				t.Fatalf("partial replay did not recover on a fresh PID: %+v", r)
			}
			f.absent(store.ApplyTxFile)
		})
	}
}

func us2ReloadReservations(t *testing.T, cli string) {
	f := us2New(t, cli)
	entered, resume, pause := us2Paused()
	defer resume()
	f.startWithOptions(Options{reload: func(ctx context.Context, c *core.Client, data []byte) (core.MutationResult, error) {
		pause(ctx)
		return c.Reload(ctx, data)
	}})
	f.apply(1, 0)
	f.cfg.Core.LogLevel = "error"
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	done := f.asyncApply(context.Background(), struct{}{})
	us2Await(t, entered)
	if tx := f.wal(); tx.ExecMode != "reload" || !slices.Equal(tx.AffectedRoutes, []string{"a", "b"}) {
		t.Fatalf("global reload omitted an unchanged sibling: %+v", tx)
	}
	for _, reply := range []us1RPC{f.cliJSON(6, "env", "resolve", "b"), f.cliJSON(6, "run", "b", "--", "/bin/true")} {
		if reply.Error == nil || reply.Error.Details["reason"] != "apply_in_progress" {
			t.Fatalf("sibling was blocked for the wrong reason: %+v", reply.Error)
		}
	}
	resume()
	got := us2AwaitResponse(t, done)
	if got.err != nil || got.status != 200 {
		t.Fatalf("reload failed: %+v", got)
	}
	f.receipt("apply", "applied", 0, 1)
}

func us2DiskFaults(t *testing.T, cli string) {
	for _, tc := range []struct {
		name string
		file string
		op   stateFileOperation
	}{
		{"w1", store.ApplyTxFile, stateWrite},
		{"w2", store.RuntimeStateFile, stateWrite},
		{"receipt", store.ApplyLastFile, stateWrite},
		{"w3", store.ApplyTxFile, stateRemove},
	} {
		for _, after := range []bool{false, true} {
			phase := "pre_replace"
			if after {
				phase = "dirsync_unconfirmed"
			}
			t.Run(tc.name+"/"+phase, func(t *testing.T) {
				f := us2New(t, cli)
				var m us2Metrics
				f.startWithOptions(m.options())
				first := f.apply(1, 0)
				baseStarts, baseReloads := m.starts.Load(), m.reloads.Load()
				priorPID := f.record().PID
				beforeState, priorReceipt := f.read(store.RuntimeStateFile), f.read(store.ApplyLastFile)
				baseUnlinks := m.unlinks.Load()
				f.cfg.Core.LogLevel = "error"
				us1Must(t, store.WriteConfig(f.input, f.cfg))
				fault := &us2Fault{file: tc.file, op: tc.op, after: after}
				m.fault.Store(fault)
				f.apiError(http.MethodPost, "/v1/apply", struct{}{}, 500, "internal_error", 1)
				m.fault.Store(nil)
				if !fault.injected.Load() {
					t.Fatal("requested fault did not fire")
				}
				if tc.name == "w1" {
					f.absent(store.ApplyTxFile)
					wantUnlinks := baseUnlinks
					if after {
						wantUnlinks++
					}
					if m.reloads.Load() != 0 || m.unlinks.Load() != wantUnlinks ||
						!bytes.Equal(beforeState, f.read(store.RuntimeStateFile)) || !bytes.Equal(priorReceipt, f.read(store.ApplyLastFile)) {
						t.Fatal("unconfirmed new W1 was used as a mutation authorization")
					}
					f.listeners(priorPID, f.a, f.b)
					return
				}
				if tc.name == "w2" {
					f.viewsInFlight()
					if tx := f.wal(); tx.State != "committing" || (f.stateData().CommittedTxID == tx.TxID) != after {
						t.Fatalf("incorrect W2 crash boundary: %+v", tx)
					}
				}
				if tc.name == "w3" && after {
					f.absent(store.ApplyTxFile)
				} else {
					f.wal()
				}
				if tc.name == "w2" && !after {
					if !bytes.Equal(beforeState, f.read(store.RuntimeStateFile)) {
						t.Fatal("pre-replace W2 failure published the runtime state")
					}
					r := f.receipt("apply", "rolled_back", 1, 1)
					if r.RecoveredOnStartup || r.SnapshotID != first.SnapshotID || f.record().PID == priorPID ||
						r.Starts != int(m.starts.Load()-baseStarts) || r.Reloads != int(m.reloads.Load()-baseReloads) {
						t.Fatalf("live uncommitted W2 recovery: %+v", r)
					}
				} else {
					writes, syncs, receiptSyncs := m.receiptWrites.Load(), m.stateSyncs.Load(), m.receiptSyncs.Load()
					r := f.receipt("apply", "applied", 0, 1)
					if r.RecoveredOnStartup || r.SnapshotID == first.SnapshotID || m.stateSyncs.Load() <= syncs {
						t.Fatalf("live finalization failed: %+v", r)
					}
					if (tc.name == "receipt" && after) || tc.name == "w3" {
						if m.receiptWrites.Load() != writes {
							t.Fatal("finalization rewrote a matching receipt")
						}
					}
					if !(tc.name == "w3" && after) && m.receiptSyncs.Load() <= receiptSyncs {
						t.Fatal("finalization did not fsync the receipt")
					}
					f.listeners(priorPID, f.a, f.b)
				}
				f.absent(store.ApplyTxFile)
			})
		}
	}
}

func us2W1Cleanup(t *testing.T, cli string) {
	for _, after := range []bool{false, true} {
		name := "unlink_retry"
		if after {
			name = "dirsync_retry"
		}
		t.Run(name, func(t *testing.T) {
			f := us2New(t, cli)
			var m us2Metrics
			opts := m.options()
			var cleanupArmed atomic.Bool
			diskIO := opts.stateIO
			opts.stateIO = func(name string, op stateFileOperation, perform func() error) error {
				if name == store.ApplyTxFile && op == stateRemove && cleanupArmed.Swap(false) {
					fault := &us2Fault{file: name, op: op, after: after}
					return diskIO(name, op, func() error { return fault.run(name, op, perform) })
				}
				return diskIO(name, op, perform)
			}
			f.startWithOptions(opts)
			first := f.apply(1, 0)
			old := f.record().PID
			f.cfg.Core.LogLevel = "error"
			us1Must(t, store.WriteConfig(f.input, f.cfg))
			priorState := f.read(store.RuntimeStateFile)
			cleanupArmed.Store(true)
			m.fault.Store(&us2Fault{file: store.ApplyTxFile, op: stateWrite, after: true})
			info := f.apiError(http.MethodPost, "/v1/apply", struct{}{}, 500, "internal_error", 1)
			m.fault.Store(nil)
			if after {
				f.absent(store.ApplyTxFile)
				if info.Details["reason"] != "tx_cleanup_durability_unconfirmed" {
					t.Fatalf("unconfirmed compensating unlink: %+v", info)
				}
			} else if tx := f.wal(); tx.State != "applying" || !tx.PriorCoreRunning {
				t.Fatalf("failed compensating unlink lost its unconfirmed W1: %+v", tx)
			}
			baseUnlinks, syncs := m.unlinks.Load(), m.stateSyncs.Load()
			r := f.receipt("apply", "applied", 1, 0)
			if r.SnapshotID != first.SnapshotID || m.reloads.Load() != 0 || m.starts.Load() != 1 || !bytes.Equal(priorState, f.read(store.RuntimeStateFile)) {
				t.Fatalf("unconfirmed W1 was reconciled as an activated candidate: %+v", r)
			}
			if (after && m.stateSyncs.Load() <= syncs) || (!after && m.unlinks.Load() != baseUnlinks+1) {
				t.Fatal("GET apply/last did not retry failed W1 cleanup")
			}
			f.listeners(old, f.a, f.b)
			f.absent(store.ApplyTxFile)
		})
	}
}

func us2ReplacementW1(t *testing.T, cli string) {
	f := us2New(t, cli)
	var m us2Metrics
	f.startWithOptions(m.options())
	first := f.apply(1, 0)
	foreign := f.occupy()
	blocked := f.blockRecovery(first.SnapshotID, foreign)
	us1Must(t, foreign.Close())
	priorReceipt := f.read(store.ApplyLastFile)
	priorState := f.read(store.RuntimeStateFile)
	unlinks, launches := m.unlinks.Load(), m.starts.Load()
	m.fault.Store(&us2Fault{file: store.ApplyTxFile, op: stateWrite, after: true})
	info := f.apiError(http.MethodPost, "/v1/rollback", struct{}{}, 500, "internal_error", 1)
	m.fault.Store(nil)
	wal := f.wal()
	if info.Details["reason"] != "tx_commit_durability_unconfirmed" || wal.Operation != "rollback" || wal.TxID == blocked.TxID ||
		wal.PriorCoreRunning || !slices.Contains(wal.CandidateRouteNames, "reserved") || !slices.Contains(wal.AffectedRoutes, "reserved") ||
		!slices.Contains(wal.PriorEndpoints, blocked.CandidateEndpoints[0]) || m.unlinks.Load() != unlinks || m.starts.Load() != launches ||
		!bytes.Equal(priorReceipt, f.read(store.ApplyLastFile)) || !bytes.Equal(priorState, f.read(store.RuntimeStateFile)) {
		t.Fatalf("replacement W1 lost reservations or authorized a core mutation: %+v", wal)
	}
	m.fault.Store(&us2Fault{file: ".", op: stateSync})
	f.apiError(http.MethodGet, us2Last, nil, 500, "internal_error", 1)
	m.fault.Store(nil)
	if m.starts.Load() != launches || m.unlinks.Load() != unlinks || f.wal().TxID != wal.TxID {
		t.Fatal("reconciliation touched the unconfirmed replacement WAL")
	}
	f.receipt("rollback", "failed_unrecovered", 0, 0)
	f.cliJSON(0, "rollback")
	f.receipt("rollback", "rolled_back", 1, 0)
}

func us2ReuseAndLegacy(t *testing.T, cli string) {
	f := us2New(t, cli)
	var m us2Metrics
	f.startWithOptions(m.options())
	first := f.apply(1, 0)
	name := "snapshots/" + first.SnapshotID + "/sha256sums"
	file := filepath.Join(f.paths.StateDir, name)
	original, err := os.Stat(file)
	us1Must(t, err)
	old := f.record().PID
	base := f.a
	f.a.NoProxy = []string{"changed.invalid"}
	f.routes(f.a, f.b)
	second := f.apply(0, 0)
	f.routes(base, f.b)
	third := f.apply(0, 0)
	current, err := os.Stat(file)
	us1Must(t, err)
	if first.SnapshotID == second.SnapshotID || third.SnapshotID != first.SnapshotID || third.Generation <= second.Generation ||
		!os.SameFile(original, current) || f.record().PID != old {
		t.Fatalf("A-B-A did not reuse the immutable snapshot: %+v %+v %+v", first, second, third)
	}
	f.routes(f.a, f.b)
	f.apply(0, 0)
	saved := f.read(name)
	us1Must(t, f.state.WriteFileAtomic(name, []byte("tampered\n"), store.PrivateFileMode))
	f.routes(base, f.b)
	walWrites := m.walWrites.Load()
	f.apiError(http.MethodPost, "/v1/apply", struct{}{}, 500, "internal_error", 1)
	if m.walWrites.Load() != walWrites || f.stateData().ActiveSnapshotID != second.SnapshotID {
		t.Fatal("tampered existing snapshot reached W1")
	}
	us1Must(t, f.state.WriteFileAtomic(name, saved, store.PrivateFileMode))
	f.routes(f.a, f.b)
	f.removeLoadedDigests()
	if restarted := f.apply(1, 0); restarted.SnapshotID != second.SnapshotID || f.record().PID == old || f.record().LoadedGeoDataDigests == nil {
		t.Fatalf("legacy healthy core did not re-pin GeoData: %+v", restarted)
	}
}

func (f *us2Fixture) removeLoadedDigests() {
	f.t.Helper()
	var runtime map[string]json.RawMessage
	us1Must(f.t, json.Unmarshal(f.read(core.RuntimeFile), &runtime))
	delete(runtime, "loaded_geodata_digests")
	us1Must(f.t, f.state.WriteJSONAtomic(core.RuntimeFile, runtime))
}

func us2ValidatedBinary(t *testing.T, cli string) {
	f := us2New(t, cli)
	bin := filepath.Join(t.TempDir(), "mihomo")
	us1Must(t, os.Symlink(us1Mihomo, bin))
	f.cfg.Core.Binary = bin
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	file, original, err := core.OpenMihomoBinary(us1Mihomo)
	us1Must(t, err)
	us1Must(t, file.Close())
	var calls atomic.Int32
	f.startWithOptions(Options{ValidateExec: func(ctx context.Context, dir, cfg, binary *os.File) ([]byte, error) {
		var st unix.Stat_t
		if err := unix.Fstat(int(binary.Fd()), &st); err != nil || st.Ino != original.Ino || uint64(st.Dev) != original.Dev {
			t.Errorf("validation lost the pinned executable: %v, %+v", err, st)
		}
		out, err := core.RunMihomoValidation(ctx, dir, cfg, binary)
		if calls.Add(1) == 1 && err == nil {
			if err := os.Symlink("/bin/false", bin+".next"); err != nil {
				t.Error(err)
			} else if err := os.Rename(bin+".next", bin); err != nil {
				t.Error(err)
			}
		}
		return out, err
	}})
	f.apply(1, 0)
	old := f.record()
	if old.ExeIno != original.Ino || old.ExeDev != original.Dev {
		t.Fatalf("live exec reopened the swapped symlink: %+v", old)
	}
	f.cfg.Core.LogLevel = "debug"
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	f.apply(0, 1)
	if f.record().PID != old.PID || calls.Load() != 2 {
		t.Fatal("hot apply did not validate with the running executable FD")
	}
}

func us2GeoDataAB(t *testing.T, cli string) {
	f := us2New(t, cli)
	a := f.geoData("a.invalid")
	f.start()
	first := f.apply(1, 0)
	old := f.record()
	f.restrictedGeoData(a)
	b := f.geoData("b.invalid")
	second := f.apply(1, 0)
	f.restrictedGeoData(b)
	if a == b || f.record().PID == old.PID || second.SnapshotID == first.SnapshotID {
		t.Fatal("GeoData content change did not force a restart")
	}
	old = f.record()
	f.geoData("a.invalid")
	if third := f.apply(1, 0); third.SnapshotID != first.SnapshotID || f.record().PID == old.PID {
		t.Fatalf("restoring GeoData A did not recycle the B PID: %+v", third)
	}
	f.restrictedGeoData(a)
}

func (f *us2Fixture) restrictedGeoData(digest string) {
	f.t.Helper()
	dir, err := os.Stat(filepath.Join(f.paths.StateDir, core.HomeDir))
	us1Must(f.t, err)
	file, err := os.Stat(filepath.Join(f.paths.StateDir, core.HomeDir, "geosite.dat"))
	us1Must(f.t, err)
	if dir.Mode().Perm() != 0o500 || file.Mode().Perm() != 0o400 ||
		store.SHA256Hex(f.read(core.HomeDir+"/geosite.dat")) != digest || f.record().LoadedGeoDataDigests["geosite.dat"] != digest {
		f.t.Fatal("live Mihomo home did not retain the pinned read-only GeoData")
	}
	f.assertRestrictedCore()
	f.assertNoCacheDB()
}

func us2ActivationFailures(t *testing.T, cli string) {
	for _, mode := range []string{"new_route", "port_migration", "geodata_restart"} {
		t.Run(mode, func(t *testing.T) {
			f := us2New(t, cli)
			upstream := us1MockProxy(t, "verified-lkg-exit")
			origin, directHits := us1Origin(t, "127.0.0.1", "unexpected-direct-exit")
			f.subscription("", map[string]*us1Upstream{"first": upstream, "second": us1MockProxy(t, "unexpected-sibling-exit")})
			var geo string
			if mode == "geodata_restart" {
				geo = f.geoData("original.invalid")
			}
			f.start()
			first := f.apply(1, 0)
			old := f.record().PID
			foreign := f.occupy()
			starts, reloads := 0, 2
			switch mode {
			case "new_route":
				f.routes(f.a, f.b, us1Route("c", route.Pinned, "127.0.0.1", us2Port(foreign), us2First))
			case "port_migration":
				moved := f.a
				moved.ListenPort = us2Port(foreign)
				f.routes(moved, f.b)
				starts = 1
			case "geodata_restart":
				f.geoData("candidate.invalid")
				f.routes(f.a, f.b, us1Route("c", route.Pinned, "127.0.0.1", us2Port(foreign), us2First))
				starts, reloads = 2, 0
			}
			out := f.cliJSON(7, "apply")
			if out.Error == nil || out.Error.Code != "apply_rolled_back" {
				t.Fatalf("wrong rollback error: %+v", out.Error)
			}
			r := f.receipt("apply", "rolled_back", starts, reloads)
			pid := f.record().PID
			if (pid == old) != (starts == 0) || r.SnapshotID != first.SnapshotID || r.RecoveredOnStartup || f.stateData().CoreHealth != "healthy" {
				t.Fatalf("activation failure did not restore the verified LKG: %+v, PID %d (old %d)", r, pid, old)
			}
			f.listeners(pid, f.a, f.b)
			if mode == "port_migration" {
				us1Get(t, us1RouteURL(f.a), origin.URL, "verified-lkg-exit")
			}
			us1Get(t, us1RouteURL(f.b), origin.URL, "verified-lkg-exit")
			if directHits.Load() != 0 {
				t.Fatal("rollback leaked pinned traffic directly to the origin")
			}
			f.assertForeign(foreign)
			f.absent(store.ApplyTxFile)
			if geo != "" {
				f.restrictedGeoData(geo)
			}
		})
	}
	t.Run("live_unconfirmed_configs", func(t *testing.T) {
		f := us2New(t, cli)
		origin := f.configureRollbackUpstreams()
		var starts, reloads atomic.Int32
		accepted := make(chan *us2HeldReload, 1)
		entered, resume, pause := us2Paused()
		defer resume()
		f.startWithOptions(Options{
			reload: func(ctx context.Context, _ *core.Client, data []byte) (core.MutationResult, error) {
				if reloads.Add(1) != 1 {
					return core.MutationResult{}, errors.New("unexpected same-PID rollback")
				}
				runtime, err := core.ReadRuntime(f.state)
				if err != nil || runtime == nil {
					return core.MutationResult{}, fmt.Errorf("could not read original core identity: %v", err)
				}
				secret, err := store.ReadCoreSecret(f.state)
				if err != nil {
					return core.MutationResult{}, err
				}
				held, err := us2HoldReload(ctx, runtime, secret, data)
				if err != nil {
					t.Error(err)
					return core.MutationResult{}, err
				}
				t.Cleanup(func() { _ = held.Close() })
				accepted <- held
				return core.MutationResult{WroteAnyByte: true}, io.ErrUnexpectedEOF
			},
			beforeLaunch: func(ctx context.Context) {
				if starts.Add(1) == 2 {
					pause(ctx)
				}
			},
		})
		first := f.apply(1, 0)
		old := f.record()
		candidate := us1Route("candidate", route.Pinned, "127.0.0.1", us1Ports(t, 1)[0], us2Second)
		f.routes(f.a, f.b, candidate)
		done := f.asyncApply(context.Background(), struct{}{})
		us2Await(t, entered)
		var held *us2HeldReload
		select {
		case held = <-accepted:
		default:
			t.Fatal("recovery started without an outstanding candidate PUT")
		}
		f.assertCoreExited(old)
		f.assertAbsentEndpoint(candidate)
		resume()
		got := us2AwaitResponse(t, done)
		if got.err != nil || got.status != 500 || got.reply.Error == nil || got.reply.Error.Code != "apply_rolled_back" {
			t.Fatalf("live ambiguous PUT did not roll back: %+v", got)
		}
		receipt := f.receipt("apply", "rolled_back", 1, 1)
		pid := f.record().PID
		if receipt.SnapshotID != first.SnapshotID || pid == old.PID || reloads.Load() != 1 || f.stateData().CoreHealth != "healthy" {
			t.Fatalf("live ambiguous PUT reused the previous PID or configuration: %+v", receipt)
		}
		held.assertDiscarded(t)
		f.assertAbsentEndpoint(candidate)
		f.listeners(pid, f.a, f.b)
		us1Get(t, us1RouteURL(f.a), origin, "verified-lkg-exit")
		us1Get(t, us1RouteURL(f.b), origin, "verified-lkg-exit")
		f.absent(store.ApplyTxFile)
	})
	t.Run("IPv4_IPv6_release", func(t *testing.T) {
		f := us2New(t, cli)
		f.start()
		f.apply(1, 0)
		pid := f.record().PID
		for _, host := range []string{"::1", "127.0.0.1"} {
			prior := f.a
			f.a.ListenHost = host
			f.routes(f.a, f.b)
			f.apply(0, 1)
			f.listeners(pid, f.a, f.b)
			f.assertAbsentEndpoint(prior)
		}
	})
}

func us2CorruptLKG(t *testing.T, cli string) {
	t.Run("rollback_operational_preflight", func(t *testing.T) { us2RollbackPreflight(t, cli) })
	t.Run("explicit_rollback_from_degraded", func(t *testing.T) {
		f := us2New(t, cli)
		f.start()
		first := f.apply(1, 0)
		old := f.record().PID
		prior := f.read(store.ApplyLastFile)
		f.stopControl()
		us1Must(t, f.state.RemoveFile("snapshots/"+first.SnapshotID+"/sha256sums"))
		f.start()
		if f.stateData().CoreHealth != "degraded" || !bytes.Equal(prior, f.read(store.ApplyLastFile)) {
			t.Fatal("passive re-adoption changed the live receipt")
		}
		f.apiError(http.MethodPost, "/v1/rollback", struct{}{}, 500, "apply_failed_unrecovered", 8)
		r := f.receipt("rollback", "failed_unrecovered", 0, 1)
		if r.Error.Details["reason"] != "lkg_snapshot_corrupt" || f.stateData().CoreHealth != "isolated" || f.record().PID != old {
			t.Fatalf("degraded corrupt LKG did not enter verified isolation: %+v", r)
		}
		f.assertAbsentEndpoint(f.a)
		f.assertAbsentEndpoint(f.b)
		f.absent(store.ApplyTxFile)
	})
	for _, mode := range []string{"dead_core", "tainted_core", "unresponsive_controller", "missing_listener"} {
		t.Run("stale_healthy/"+mode, func(t *testing.T) {
			f := us2New(t, cli)
			f.start()
			first := f.apply(1, 0)
			old := f.record()
			switch mode {
			case "dead_core":
				f.stopPID()
			case "tainted_core":
				us1Must(t, f.state.WriteJSONAtomic(taintFile, route.SelectorTaint{
					CoreIdentity: old.CoreIdentity, TaintedGroups: []string{"hoopa-route::a"},
				}))
			case "unresponsive_controller":
				alt, err := store.NewCoreSecret()
				us1Must(t, err)
				us1Must(t, f.state.WriteFileAtomic(store.CoreSecretFile, []byte(alt), store.PrivateFileMode))
			case "missing_listener":
				secret, err := store.ReadCoreSecret(f.state)
				us1Must(t, err)
				client, err := old.NewClient(secret, nil)
				us1Must(t, err)
				defer client.CloseIdleConnections()
				partial := fmt.Sprintf("mixed-port: 0\nallow-lan: false\nexternal-controller: %s\nsecret: %s\nlisteners:\n  - name: hoopa-in::b\n    type: mixed\n    listen: %s\n    port: %d\n    proxy: DIRECT\nrules:\n  - MATCH,DIRECT\n",
					old.ControllerListen, secret, f.b.ListenHost, f.b.ListenPort)
				_, err = client.Reload(context.Background(), []byte(partial))
				us1Must(t, err)
				f.assertAbsentEndpoint(f.a)
			}
			if f.stateData().CoreHealth != "healthy" {
				t.Fatalf("expected stale healthy state before rollback, got %+v", f.stateData())
			}
			us1Must(t, f.state.WriteFileAtomic("snapshots/"+first.SnapshotID+"/sha256sums", []byte("tampered\n"), store.PrivateFileMode))
			got := f.apiError(http.MethodPost, "/v1/rollback", struct{}{}, 500, "apply_failed_unrecovered", 8)
			if got.Details["reason"] != "lkg_snapshot_corrupt" {
				t.Fatalf("stale-healthy %s corrupt LKG returned wrong error details: %+v", mode, got)
			}
			wantHealth, wantReason, wantReloads := "stopped", "core_stopped", 0
			if mode == "dead_core" {
				wantReason = "snapshot_corrupt"
			} else if mode == "missing_listener" {
				wantHealth, wantReason, wantReloads = "isolated", "rollback_failed_isolated", 1
			}
			r := f.receipt("rollback", "failed_unrecovered", 0, wantReloads)
			state := f.stateData()
			if r.Error == nil || r.Error.Details["reason"] != "lkg_snapshot_corrupt" ||
				state.CoreHealth != wantHealth || state.Routes["a"].Status != "unavailable" ||
				state.Routes["a"].Reason != wantReason || state.Routes["b"].Reason != wantReason {
				t.Fatalf("stale-healthy %s corrupt LKG did not isolate cleanly: state=%+v receipt=%+v", mode, state, r)
			}
			f.assertAbsentEndpoint(f.a)
			f.assertAbsentEndpoint(f.b)
			f.absent(store.ApplyTxFile)
			if wantHealth == "stopped" {
				f.absent(core.RuntimeFile)
				f.absent(taintFile)
			} else if f.record().PID != old.PID {
				t.Fatalf("missing_listener live isolation changed PID: got %d want %d", f.record().PID, old.PID)
			}
		})
	}
	for _, tc := range []struct {
		name    string
		drain   bool
		foreign bool
		block   string
	}{
		{"released", false, false, ""},
		{"foreign_port", false, true, "unverified_tx_port_conflict"},
		{"log_sink_draining", true, false, "isolation_unverified"},
		{"drain_precedes_conflict", true, true, "isolation_unverified"},
	} {
		t.Run("no_live_pid/"+tc.name, func(t *testing.T) {
			f := us2New(t, cli)
			f.start()
			first := f.apply(1, 0)
			f.stopControl()
			f.stopPID()
			coreBefore := f.read(core.RuntimeFile)
			tx := f.pending("metadata_only", first.SnapshotID, true)
			if tc.foreign {
				foreign := f.occupy()
				tx.CandidateEndpoints = []store.Endpoint{{Protocol: "tcp", Host: "127.0.0.1", Port: us2Port(foreign), Role: "route:reserved"}}
				defer f.assertForeign(foreign)
			}
			if tc.drain {
				logs, err := f.state.OpenDir("logs")
				us1Must(t, err)
				defer logs.Close()
				lock, err := logs.OpenFile(".log-sink.lock", os.O_RDWR)
				us1Must(t, err)
				defer lock.Close()
				us1Must(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			}
			us1Must(t, f.state.RemoveFile("snapshots/"+first.SnapshotID+"/sha256sums"))
			us1Must(t, store.WriteApplyTransaction(f.state, tx))
			f.startWithOptions(Options{SettlementTimeout: 250 * time.Millisecond})
			state := f.stateData()
			if state.LKGSnapshotID != first.SnapshotID || state.CommittedTxID != tx.TxID {
				t.Fatalf("incorrect corrupt-LKG recovery pointers: %+v", state)
			}
			if tc.block == "" {
				r := f.receipt("apply", "failed_unrecovered", 0, 0)
				if state.CoreHealth != "stopped" || state.Routes["a"].Reason != "snapshot_corrupt" ||
					!r.RecoveredOnStartup || r.Error.Details["reason"] != "lkg_snapshot_corrupt" {
					t.Fatalf("unexpected release on corrupt LKG: %+v %+v", state, r)
				}
				f.absent(store.ApplyTxFile)
				f.absent(core.RuntimeFile)
			} else {
				r := f.receipt("apply", "isolation_unverified", 0, 0)
				wal := f.wal()
				if wal.BlockingReason != tc.block || !wal.PriorCoreRunning || state.CoreHealth != "degraded" ||
					state.Routes["a"].Reason != tc.block || !r.RecoveredOnStartup || r.Error.Details["failure_reason"] != "lkg_snapshot_corrupt" ||
					!bytes.Equal(coreBefore, f.read(core.RuntimeFile)) {
					t.Fatalf("unexpected retained isolation: %+v %+v", wal, state)
				}
			}
		})
	}
}

func us2RollbackPreflight(t *testing.T, cli string) {
	for _, tc := range []struct {
		name, health, code, message string
		status, exit                int
	}{
		{"missing_secret", "healthy", "internal_error", "persistent Mihomo secret", 500, 1},
		{"unsafe_launch_path", "healthy", "validation_failed", "Mihomo launch paths", 422, 3},
		{"healthy_scratch", "healthy", "internal_error", "validation scratch directory", 500, 1},
		{"degraded_scratch", "degraded", "internal_error", "validation scratch directory", 500, 1},
		{"validator_io", "healthy", "internal_error", "input/output error", 500, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := us2New(t, cli)
			var m us2Metrics
			var validatorIO atomic.Bool
			opts := m.options()
			opts.ValidateExec = func(ctx context.Context, dir, cfg, bin *os.File) ([]byte, error) {
				if validatorIO.Load() {
					return nil, unix.EIO
				}
				return core.RunMihomoValidation(ctx, dir, cfg, bin)
			}
			f.startWithOptions(opts)
			first := f.apply(1, 0)
			old := f.record()
			if tc.health == "degraded" {
				f.stopControl()
				us1Must(t, f.state.WriteJSONAtomic(taintFile, route.SelectorTaint{
					CoreIdentity: old.CoreIdentity, TaintedGroups: []string{"hoopa-route::a"},
				}))
				f.startWithOptions(opts)
			}
			var unusablePath string
			switch tc.name {
			case "missing_secret":
				us1Must(t, f.state.RemoveFile(store.CoreSecretFile))
			case "unsafe_launch_path":
				f.removeLoadedDigests()
				unusablePath = filepath.Join(f.paths.StateDir, "logs")
			case "validator_io":
				validatorIO.Store(true)
			default:
				unusablePath = f.paths.TmpDir
			}
			if unusablePath != "" {
				us1Must(t, os.Chmod(unusablePath, 0o755))
				defer func() { us1Must(t, os.Chmod(unusablePath, store.PrivateDirMode)) }()
			}
			if state := f.stateData(); state.CoreHealth != tc.health || state.LKGSnapshotID != first.SnapshotID {
				t.Fatalf("rollback preflight fixture has unexpected state: %+v", state)
			}
			before, coreBefore, receipt := f.read(store.RuntimeStateFile), f.read(core.RuntimeFile), f.read(store.ApplyLastFile)
			writes := m.walWrites.Load()
			info := f.apiError(http.MethodPost, "/v1/rollback", struct{}{}, tc.status, tc.code, tc.exit)
			if info.Details["reason"] == "lkg_snapshot_corrupt" || info.Details["starts"] != float64(0) || info.Details["reloads"] != float64(0) ||
				!strings.Contains(info.Message, tc.message) {
				t.Fatalf("rollback mislabeled the preflight failure: %+v", info)
			}
			if m.walWrites.Load() != writes || m.starts.Load() != 1 || m.reloads.Load() != 0 ||
				!bytes.Equal(before, f.read(store.RuntimeStateFile)) || !bytes.Equal(coreBefore, f.read(core.RuntimeFile)) ||
				!bytes.Equal(receipt, f.read(store.ApplyLastFile)) {
				t.Fatal("operational preflight failure changed runtime state or dispatched a mutation")
			}
			f.absent(store.ApplyTxFile)
			f.listeners(old.PID, f.a, f.b)
		})
	}
}

func us2Isolation(t *testing.T, cli string) {
	for _, mode := range []string{"matching_geodata", "unknown_geodata", "different_geodata", "stopped"} {
		t.Run(mode, func(t *testing.T) {
			f := us2New(t, cli)
			geo := f.geoData("original.invalid")
			var corruptFile atomic.Pointer[string]
			var neverRead atomic.Bool
			var committedWAL, begunWAL atomic.Pointer[store.ApplyTransaction]
			f.startWithOptions(Options{
				reload: func(ctx context.Context, c *core.Client, data []byte) (core.MutationResult, error) {
					result, err := c.Reload(ctx, data)
					if name := corruptFile.Swap(nil); name != nil && err == nil {
						if err := f.state.WriteFileAtomic(*name, []byte("corrupt sums\n"), store.PrivateFileMode); err != nil {
							t.Error(err)
						}
						if mode == "stopped" {
							return core.MutationResult{WroteAnyByte: result.WroteAnyByte}, io.ErrUnexpectedEOF
						}
						neverRead.Store(true)
					}
					return result, err
				},
				getSelector: func(ctx context.Context, c *core.Client, group string) (core.Group, error) {
					if neverRead.Load() && group == "hoopa-route::a" {
						return core.Group{}, io.ErrUnexpectedEOF
					}
					return c.GetGroup(ctx, group)
				},
				afterWAL: func(context.Context) {
					tx, err := store.ReadApplyTransaction(f.state)
					if err != nil {
						t.Error(err)
					}
					begunWAL.Store(tx)
				},
				stateIO: func(name string, op stateFileOperation, perform func() error) error {
					if name == store.RuntimeStateFile && op == stateWrite {
						tx, err := store.ReadApplyTransaction(f.state)
						if err != nil {
							return err
						}
						committedWAL.Store(tx)
					}
					return perform()
				},
			})
			first := f.apply(1, 0)
			pid := f.record().PID
			sums := "snapshots/" + first.SnapshotID + "/sha256sums"
			saved := f.read(sums)
			corruptFile.Store(&sums)
			f.cfg.Core.LogLevel = "error"
			us1Must(t, store.WriteConfig(f.input, f.cfg))
			f.apiError(http.MethodPost, "/v1/apply", struct{}{}, 500, "apply_failed_unrecovered", 8)
			neverRead.Store(false)
			wantHealth, wantReason, reloads := "isolated", "rollback_failed_isolated", 2
			if mode == "stopped" {
				wantHealth, wantReason, reloads = "stopped", "core_stopped", 1
			}
			r := f.receipt("apply", "failed_unrecovered", 0, reloads)
			state, wal := f.stateData(), committedWAL.Load()
			if wal == nil || !wal.PriorCoreRunning || !slices.Equal(wal.AffectedRoutes, []string{"a", "b"}) || state.LKGSnapshotID != first.SnapshotID ||
				state.CoreHealth != wantHealth || state.Routes["a"].Reason != wantReason || state.Routes["b"].Reason != wantReason ||
				r.Error.Details["reason"] != "lkg_snapshot_corrupt" || len(r.ClosedListeners) != 2 {
				t.Fatalf("isolation changed prior liveness or left routes exposed: state=%+v WAL=%+v record=%+v", state, wal, r)
			}
			f.assertAbsentEndpoint(f.a)
			f.assertAbsentEndpoint(f.b)
			f.absent(store.ApplyTxFile)
			if mode == "stopped" {
				f.absent(core.RuntimeFile)
			} else if original := f.record(); original.PID != pid || original.LoadedGeoDataDigests["geosite.dat"] != geo {
				t.Fatalf("controller isolation changed PID or loaded GeoData: %+v", original)
			}
			us1Must(t, f.state.WriteFileAtomic(sums, saved, store.PrivateFileMode))
			if mode == "unknown_geodata" {
				f.removeLoadedDigests()
			} else if mode == "different_geodata" {
				geo = f.geoData("new.invalid")
			}
			starts, reloads := 1, 0
			if mode == "matching_geodata" {
				starts, reloads = 0, 1
			}
			f.apply(starts, reloads)
			if tx := begunWAL.Load(); tx == nil || tx.PriorCoreRunning != (mode != "stopped") || (f.record().PID == pid) != (starts == 0) {
				t.Fatalf("recovery chose the wrong old-PID/GeoData branch: %+v", tx)
			}
			f.restrictedGeoData(geo)
		})
	}
}

func us2NoLKG(t *testing.T, cli string) {
	for _, blocked := range []bool{false, true} {
		name := "stop_only"
		if blocked {
			name = "blocked_receipt_preserved"
		}
		t.Run(name, func(t *testing.T) {
			f := us2New(t, cli)
			if blocked {
				foreign := f.occupy()
				f.b.ListenPort = us2Port(foreign)
				f.routes(f.a, f.b)
				defer f.assertForeign(foreign)
			}
			f.startWithOptions(Options{getSelector: func(context.Context, *core.Client, string) (core.Group, error) {
				return core.Group{}, io.ErrUnexpectedEOF
			}})
			before := f.read(store.RuntimeStateFile)
			f.apiError(http.MethodPost, "/v1/rollback", struct{}{}, 409, "no_lkg_snapshot", 3)
			f.receipt("rollback", "validation_failed", 0, 0)
			if !bytes.Equal(before, f.read(store.RuntimeStateFile)) {
				t.Fatal("no-LKG rejection changed runtime state")
			}
			if !blocked {
				f.apiError(http.MethodPost, "/v1/apply", struct{}{}, 500, "apply_failed_unrecovered", 8)
				f.receipt("apply", "failed_unrecovered", 1, 0)
				f.absent(core.RuntimeFile)
				f.absent(store.ApplyTxFile)
				f.assertAbsentEndpoint(f.a)
				f.assertAbsentEndpoint(f.b)
				return
			}
			f.apiError(http.MethodPost, "/v1/apply", struct{}{}, 500, "isolation_unverified", 8)
			f.receipt("apply", "isolation_unverified", 1, 0)
			receipt, wal, state := f.read(store.ApplyLastFile), f.read(store.ApplyTxFile), f.read(store.RuntimeStateFile)
			f.apiError(http.MethodPost, "/v1/rollback", struct{}{}, 409, "no_lkg_snapshot", 3)
			if !bytes.Equal(receipt, f.read(store.ApplyLastFile)) || !bytes.Equal(wal, f.read(store.ApplyTxFile)) || !bytes.Equal(state, f.read(store.RuntimeStateFile)) {
				t.Fatal("no-LKG rejection overwrote a blocking receipt or reservation")
			}
		})
	}
}

func (f *us2Fixture) blockRecovery(lkg string, foreign net.Listener) store.ApplyTransaction {
	f.t.Helper()
	tx := f.reserveForeignEndpoint(lkg, foreign)
	f.receipt("apply", "isolation_unverified", 0, 0)
	result := f.wal()
	if result.TxID != tx.TxID || result.BlockingReason != "isolation_unverified" {
		f.t.Fatalf("expected reserved port to block recovery: %+v", result)
	}
	return *result
}

func (f *us2Fixture) reserveForeignEndpoint(lkg string, foreign net.Listener) store.ApplyTransaction {
	f.t.Helper()
	tx := f.pending("reload", lkg, true)
	tx.CandidateRouteNames = append(tx.CandidateRouteNames, "reserved")
	tx.AffectedRoutes = append(tx.AffectedRoutes, "reserved")
	tx.CandidateEndpoints = []store.Endpoint{{Protocol: "tcp", Host: "127.0.0.1", Port: us2Port(foreign), Role: "route:reserved"}}
	us1Must(f.t, store.WriteApplyTransaction(f.state, tx))
	return tx
}

func us2RecoveryAdmission(t *testing.T, cli string) {
	t.Run("retired_reservation_release", func(t *testing.T) { us2RetiredReservations(t, cli) })
	for _, fallback := range []bool{false, true} {
		name := "verified_hot_rollback"
		if fallback {
			name = "hot_rollback_one_restart_fallback"
		}
		t.Run(name, func(t *testing.T) {
			f := us2New(t, cli)
			var unreadable atomic.Int32
			f.startWithOptions(Options{
				reload: func(ctx context.Context, c *core.Client, data []byte) (core.MutationResult, error) {
					result, err := c.Reload(ctx, data)
					if fallback && err == nil {
						unreadable.Store(2)
					}
					return result, err
				},
				getSelector: func(ctx context.Context, c *core.Client, group string) (core.Group, error) {
					if group == "hoopa-route::a" && unreadable.Load() > 0 && unreadable.Add(-1) >= 0 {
						return core.Group{}, io.ErrUnexpectedEOF
					}
					return c.GetGroup(ctx, group)
				},
			})
			first := f.apply(1, 0)
			old := f.record().PID
			f.cliJSON(0, "rollback")
			starts := 0
			if fallback {
				starts = 1
			}
			r := f.receipt("rollback", "rolled_back", starts, 1)
			if r.Error != nil || r.SnapshotID != first.SnapshotID || (f.record().PID == old) == fallback {
				t.Fatalf("explicit rollback did not restore the planned PID/snapshot: %+v", r)
			}
			f.absent(store.ApplyTxFile)
		})
	}
	t.Run("blocking_finalize_after_dirsync_failure", func(t *testing.T) {
		for _, name := range []string{store.RuntimeStateFile, store.ApplyLastFile} {
			t.Run(name, func(t *testing.T) {
				f := us2New(t, cli)
				var m us2Metrics
				f.startWithOptions(m.options())
				first := f.apply(1, 0)
				oldCore := f.read(core.RuntimeFile)
				foreign := f.occupy()
				tx := f.reserveForeignEndpoint(first.SnapshotID, foreign)
				fault := &us2Fault{file: name, op: stateWrite, after: true}
				m.fault.Store(fault)
				f.apiError(http.MethodGet, us2Last, nil, 500, "internal_error", 1)
				m.fault.Store(nil)
				wal := f.wal()
				if !fault.injected.Load() || wal.State != "isolation_unverified" || f.stateData().CommittedTxID != tx.TxID {
					t.Fatalf("blocking state was not committed before the fsync fault: %+v", wal)
				}
				writes, unlinks, syncs := m.receiptWrites.Load(), m.unlinks.Load(), m.stateSyncs.Load()
				for range 2 {
					r := f.receipt("apply", "isolation_unverified", 0, 0)
					if r.TxID != tx.TxID || r.RecoveredOnStartup || !bytes.Equal(oldCore, f.read(core.RuntimeFile)) {
						t.Fatalf("blocking finalization changed the receipt or process record: %+v", r)
					}
				}
				if name == store.RuntimeStateFile {
					writes++
				}
				if m.receiptWrites.Load() != writes || m.unlinks.Load() != unlinks || m.stateSyncs.Load() <= syncs {
					t.Fatal("blocking finalization rewrote an existing receipt or unlinked its WAL")
				}
				f.assertForeign(foreign)
			})
		}
	})
	f := us2New(t, cli)
	var m us2Metrics
	f.startWithOptions(m.options())
	first := f.apply(1, 0)
	foreign := f.occupy()
	blocked := f.blockRecovery(first.SnapshotID, foreign)
	priorReceipt := f.read(store.ApplyLastFile)
	priorWAL := f.read(store.ApplyTxFile)
	writes, unlinks, receiptSyncs := m.receiptWrites.Load(), m.unlinks.Load(), m.receiptSyncs.Load()
	f.apiError(http.MethodPost, "/v1/apply", struct{}{}, 409, "recovery_required", 8)
	f.apiError(http.MethodPut, "/v1/groups/a/select", map[string]string{"node": us2First}, 409, "recovery_required", 8)
	r := f.receipt("apply", "isolation_unverified", 0, 0)
	if r.RecoveredOnStartup || m.receiptWrites.Load() != writes || m.unlinks.Load() != unlinks || m.receiptSyncs.Load() <= receiptSyncs ||
		!bytes.Equal(priorReceipt, f.read(store.ApplyLastFile)) || !bytes.Equal(priorWAL, f.read(store.ApplyTxFile)) {
		t.Fatalf("admission did not idempotently finalize the live blocking receipt: %+v", r)
	}
	// A receipt lost after the blocking state commit is replayed before
	// reads even though normal mutation admission still returns 409.
	us1Must(t, f.state.RemoveFile(store.ApplyLastFile))
	if r := f.receipt("apply", "isolation_unverified", 0, 0); r.TxID != blocked.TxID || !bytes.Equal(priorReceipt, f.read(store.ApplyLastFile)) {
		t.Fatalf("blocking receipt replay changed its contents: %+v", r)
	}
	f.apiError(http.MethodPost, "/v1/rollback", struct{}{}, 500, "isolation_unverified", 8)
	if wal := f.wal(); wal.TxID == blocked.TxID || !slices.Contains(wal.CandidateRouteNames, "reserved") || wal.PriorCoreRunning {
		t.Fatalf("explicit recovery lost unresolved reservations: %+v", wal)
	}
	f.assertForeign(foreign)
	us1Must(t, foreign.Close())
	reply := f.cliJSON(0, "rollback")
	var result rollbackResult
	us1Must(t, json.Unmarshal(reply.Data, &result))
	if result.Operation != "rollback" || result.Outcome != "rolled_back" || result.SnapshotID != first.SnapshotID ||
		len(result.VerifiedListeners) != 2 || result.FallbackNotices == nil {
		t.Fatalf("incorrect explicit rollback response: %s", reply.Data)
	}
	r = f.receipt("rollback", "rolled_back", 1, 0)
	if r.Error != nil || r.Generation != result.Generation {
		t.Fatalf("rollback response does not match receipt: %+v", r)
	}
	f.absent(store.ApplyTxFile)
	f.apply(0, 0)
}

func us2RetiredReservations(t *testing.T, cli string) {
	t.Run("live_conflict_after_prelaunch_check", func(t *testing.T) {
		f := us2New(t, cli)
		foreign := f.occupy()
		addr := foreign.Addr().String()
		var metrics us2Metrics
		opts := metrics.options()
		reacquired := make(chan net.Listener, 1)
		opts.beforeLaunch = func(context.Context) {
			if metrics.starts.Add(1) == 2 {
				listener, err := net.Listen("tcp4", addr)
				if err != nil {
					t.Error(err)
					return
				}
				t.Cleanup(func() { _ = listener.Close() })
				reacquired <- listener
			}
		}
		f.startWithOptions(opts)
		first := f.apply(1, 0)
		blocked := f.blockRecovery(first.SnapshotID, foreign)
		us1Must(t, foreign.Close())
		f.apiError(http.MethodPost, "/v1/rollback", struct{}{}, 500, "isolation_unverified", 8)
		record := f.receipt("rollback", "isolation_unverified", 1, 0)
		wal, state := f.wal(), f.stateData()
		if wal.TxID == blocked.TxID || wal.State != "isolation_unverified" || wal.TxID != record.TxID || wal.TxID != state.CommittedTxID ||
			!containsAddress(allEndpoints(*wal), blocked.CandidateEndpoints[0]) || state.CoreHealth != "degraded" || state.Routes["a"].Status != "unavailable" {
			t.Fatalf("rollback cleared a retired endpoint bound during LKG launch: WAL %+v, state %+v", wal, state)
		}
		var listener net.Listener
		select {
		case listener = <-reacquired:
		default:
			t.Fatal("retired endpoint was not rebound during LKG launch")
		}
		f.assertForeign(listener)
		us1Must(t, listener.Close())

		// This retained global WAL still has a live, compatible controller.
		// Recovery must retire that PID before clearing the WAL.
		old := f.record()
		f.listeners(old.PID, f.a, f.b)
		f.api(http.MethodPost, "/v1/rollback", struct{}{}, http.StatusOK)
		f.receipt("rollback", "rolled_back", 1, 0)
		if f.record().PID == old.PID || metrics.starts.Load() != 3 || metrics.reloads.Load() != 0 || f.stateData().CoreHealth != "healthy" {
			t.Fatal("explicit rollback reused a live PID from the retained global transaction")
		}
		f.absent(store.ApplyTxFile)
	})

	for _, tc := range []struct {
		name, reason string
		live         bool
	}{
		{"startup_case_2c", "isolation_unverified", true},
		{"startup_case_2d", "unverified_tx_port_conflict", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := us2New(t, cli)
			f.start()
			first := f.apply(1, 0)
			old := f.record()
			f.stopControl()
			if !tc.live {
				f.stopPID()
			}
			foreign := f.occupy()
			retired := store.Endpoint{Protocol: "tcp", Host: "127.0.0.1", Port: us2Port(foreign), Role: "route:retired"}
			tx := f.pending("restart", first.SnapshotID, true)
			tx.PriorEndpoints = append(tx.PriorEndpoints, retired)
			us1Must(t, store.WriteApplyTransaction(f.state, tx))
			var metrics us2Metrics
			f.startWithOptions(metrics.options())
			record := f.receipt("apply", "isolation_unverified", 0, 0)
			wal, state := f.wal(), f.stateData()
			if wal.TxID != tx.TxID || wal.State != "isolation_unverified" || wal.BlockingReason != tc.reason ||
				state.CoreHealth != "degraded" || state.Routes["a"].Reason != tc.reason || state.CommittedTxID != tx.TxID ||
				!record.RecoveredOnStartup || metrics.starts.Load() != 0 || metrics.reloads.Load() != 0 {
				t.Fatalf("unexpected recovery with a retired reservation: WAL %+v, state %+v, receipt %+v", wal, state, record)
			}
			f.assertCoreExited(old)
			f.assertForeign(foreign)
		})
	}
}

func us2ReAdoption(t *testing.T, cli string) {
	for _, tc := range []struct {
		name string
		run  func(*testing.T, string)
	}{
		{"2a_finalize_committed", us2FinalizeStartup},
		{"2b_previous_boot", us2PreviousBoot},
		{"2c_identity_sampling", us2IdentitySampling},
		{"2c_fds_and_late_configs", us2RecoveryBinary},
		{"2c_stop_only", us2RecoverStop},
		{"2d_liveness_matrix", us2NoPIDMatrix},
		{"passive_health", us2PassiveHealth},
	} {
		t.Run(tc.name, func(t *testing.T) { tc.run(t, cli) })
	}
}

func us2FinalizeStartup(t *testing.T, cli string) {
	for _, phase := range []string{"committing", "isolation_unverified"} {
		t.Run(phase, func(t *testing.T) {
			f := us2New(t, cli)
			var m us2Metrics
			f.startWithOptions(m.options())
			first := f.apply(1, 0)
			if phase == "committing" {
				f.cfg.Core.LogLevel = "error"
				us1Must(t, store.WriteConfig(f.input, f.cfg))
				m.fault.Store(&us2Fault{file: store.ApplyTxFile, op: stateRemove})
				f.apiError(http.MethodPost, "/v1/apply", struct{}{}, 500, "internal_error", 1)
				m.fault.Store(nil)
			} else {
				f.blockRecovery(first.SnapshotID, f.occupy())
			}
			if wal := f.wal(); wal.State != phase || f.stateData().CommittedTxID != wal.TxID {
				t.Fatalf("fixture did not reach committed %s: %+v", phase, wal)
			}
			before := f.read(store.ApplyLastFile)
			f.stopControl()
			writes, unlinks, syncs, fileSyncs := m.receiptWrites.Load(), m.unlinks.Load(), m.stateSyncs.Load(), m.receiptSyncs.Load()
			f.startWithOptions(m.options())
			wantUnlinks := unlinks
			if phase == "committing" {
				wantUnlinks++
				f.absent(store.ApplyTxFile)
				f.receipt("apply", "applied", 0, 1)
			} else {
				f.receipt("apply", "isolation_unverified", 0, 0)
				f.wal()
			}
			if m.receiptWrites.Load() != writes || m.unlinks.Load() != wantUnlinks || m.stateSyncs.Load() <= syncs ||
				m.receiptSyncs.Load() <= fileSyncs || !bytes.Equal(before, f.read(store.ApplyLastFile)) {
				t.Fatal("Case 2a changed a durable receipt or discarded a blocking WAL")
			}
		})
	}
}

func us2PreviousBoot(t *testing.T, cli string) {
	f := us2New(t, cli)
	f.start()
	first := f.apply(1, 0)
	f.stopControl()
	f.stopPID()
	tx := f.pending("restart", first.SnapshotID, true)
	tx.BootID = "previous-boot-fixture"
	us1Must(t, store.WriteApplyTransaction(f.state, tx))
	f.start()
	r := f.receipt("apply", "failed_unrecovered", 0, 0)
	state := f.stateData()
	if !r.RecoveredOnStartup || state.CoreHealth != "stopped" || state.ActiveSnapshotID != first.SnapshotID ||
		state.CommittedTxID != tx.TxID || state.Routes["b"].Reason != "core_stopped" {
		t.Fatalf("previous-boot recovery restarted a stale process: %+v %+v", r, state)
	}
	f.absent(store.ApplyTxFile)
	f.absent(core.RuntimeFile)
}

func us2IdentitySampling(t *testing.T, cli string) {
	f := us2New(t, cli)
	var m us2Metrics
	f.startWithOptions(m.options())
	first := f.apply(1, 0)
	recorded := f.record()
	f.stopPID()
	helper := exec.Command("/bin/sleep", "30")
	us1Must(t, helper.Start())
	t.Cleanup(func() { _ = helper.Process.Kill(); _ = helper.Wait() })
	recorded.PID = helper.Process.Pid
	var err error
	recorded.Starttime, err = platform.ProcessStarttime(recorded.PID)
	us1Must(t, err)
	us1Must(t, f.state.WriteJSONAtomic(core.RuntimeFile, recorded))
	coreBytes := f.read(core.RuntimeFile)
	tx := f.pending("restart", first.SnapshotID, true)
	us1Must(t, store.WriteApplyTransaction(f.state, tx))
	start := time.Now()
	r := f.receipt("apply", "isolation_unverified", 0, 0)
	if time.Since(start) < 450*time.Millisecond || r.RecoveredOnStartup || f.wal().BlockingReason != "identity_unverified" ||
		!bytes.Equal(coreBytes, f.read(core.RuntimeFile)) || f.stateData().Routes["a"].Reason != "identity_unverified" {
		t.Fatalf("first identity sample did not retain the live unresolved PID: %+v", r)
	}
	walBytes, lastBytes := f.read(store.ApplyTxFile), f.read(store.ApplyLastFile)
	start = time.Now()
	f.apiError(http.MethodPost, "/v1/rollback", struct{}{}, 500, "isolation_unverified", 8)
	if time.Since(start) < 450*time.Millisecond || !bytes.Equal(walBytes, f.read(store.ApplyTxFile)) ||
		!bytes.Equal(lastBytes, f.read(store.ApplyLastFile)) || !bytes.Equal(coreBytes, f.read(core.RuntimeFile)) ||
		m.starts.Load() != 1 || m.reloads.Load() != 0 {
		t.Fatal("subsequent identity sample changed the retained files or managed process")
	}
	fd, err := platform.OpenProcessPidfd(recorded.ProcessIdentity)
	us1Must(t, err)
	us1Must(t, unix.Close(fd))
	us1Must(t, helper.Process.Kill())
	_ = helper.Wait()
	f.cliJSON(0, "rollback")
	f.receipt("rollback", "rolled_back", 1, 0)
}

func us2RecoveryBinary(t *testing.T, cli string) {
	for _, symlink := range []bool{false, true} {
		name := "global_wal_regular_binary_swap"
		if symlink {
			name = "tainted_metadata_wal_symlink_swap"
		}
		t.Run(name, func(t *testing.T) {
			f := us2New(t, cli)
			origin := f.configureRollbackUpstreams()
			f.start()
			first := f.apply(1, 0)
			old := f.record()
			secret, err := store.ReadCoreSecret(f.state)
			us1Must(t, err)
			late, err := old.NewClient(secret, nil)
			us1Must(t, err)
			defer late.CloseIdleConnections()
			f.stopControl()
			lkg, err := store.ReadSnapshot(f.state, first.SnapshotID)
			us1Must(t, err)
			bin := filepath.Join(t.TempDir(), "configured-mihomo")
			mode := "reload"
			if symlink {
				us1Must(t, os.Symlink(us1Mihomo, bin))
				us1Must(t, os.Symlink("/bin/false", bin+".next"))
				mode = "metadata_only"
				us1Must(t, f.state.WriteJSONAtomic(taintFile, route.SelectorTaint{CoreIdentity: old.CoreIdentity, TaintedGroups: []string{"hoopa-route::a"}}))
			} else {
				us2CopyExec(t, us1Mihomo, bin)
				us2CopyExec(t, "/bin/false", bin+".next")
			}
			f.cfg.Core.Binary = bin
			us1Must(t, store.WriteConfig(f.input, f.cfg))
			file, expected, err := core.OpenMihomoBinary(bin)
			us1Must(t, err)
			us1Must(t, file.Close())
			tx := f.pending(mode, first.SnapshotID, true)
			tx.AffectedRoutes = []string{"a"}
			var candidate route.Route
			var candidateYAML []byte
			if !symlink {
				candidate = us1Route("candidate", route.Pinned, "127.0.0.1", us1Ports(t, 1)[0], us2Second)
				f.routes(f.a, f.b, candidate)
				lock, err := f.paths.LockConfig(false)
				us1Must(t, err)
				compiled, err := compiler.Compile(lock, f.cache, compiler.Options{Secret: secret})
				us1Must(t, lock.Close())
				us1Must(t, err)
				us1Must(t, store.StageSnapshot(f.state, tx.TxID, compiled.Manifest, compiled.YAML))
				tx.CandidateSnapshotID = compiled.Manifest.SnapshotID
				tx.CandidateRouteNames = routeNames(compiled.Manifest.Routes)
				tx.CandidateEndpoints = manifestEndpoints(compiled.Manifest)
				candidateYAML = compiled.YAML
			}
			us1Must(t, store.WriteApplyTransaction(f.state, tx))
			var held *us2HeldReload
			if candidateYAML != nil {
				held, err = us2HoldReload(t.Context(), old, secret, candidateYAML)
				us1Must(t, err)
				defer held.Close()
				f.assertAbsentEndpoint(candidate)
				us1Get(t, us1RouteURL(f.a), origin, "verified-lkg-exit")
			}
			var upgradedBeforeSignal atomic.Bool
			entered, resume, pause := us2Paused()
			defer resume()
			f.runWithOptions(Options{
				ValidateExec: func(ctx context.Context, dir, cfg, binary *os.File) ([]byte, error) {
					out, err := core.RunMihomoValidation(ctx, dir, cfg, binary)
					if err == nil {
						err = os.Rename(bin+".next", bin)
					}
					return out, err
				},
				stateIO: func(name string, op stateFileOperation, perform func() error) error {
					if err := perform(); err != nil {
						return err
					}
					if name == store.ApplyTxFile && op == stateWrite {
						wal, err := store.ReadApplyTransaction(f.state)
						if err != nil {
							return err
						}
						if wal != nil && wal.ExecMode == "restart" && wal.State == "applying" && slices.Equal(wal.AffectedRoutes, tx.CandidateRouteNames) {
							if fd, err := platform.OpenVerifiedPidfd(old.ProcessIdentity); err == nil {
								_ = unix.Close(fd)
								upgradedBeforeSignal.Store(true)
							}
						}
					}
					return nil
				},
				beforeLaunch: pause,
			})
			us2Await(t, entered)
			if !upgradedBeforeSignal.Load() || !f.wal().PriorCoreRunning {
				t.Fatal("Case 2c signaled the core before widening its WAL")
			}
			f.assertCoreExited(old)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			mutation, lateErr := late.Reload(ctx, lkg.YAML)
			cancel()
			if lateErr == nil || mutation.WroteAnyByte || mutation.ResponseReceived {
				t.Fatal("old unconfirmed PUT /configs could still be dispatched after PID stop")
			}
			resume()
			f.waitForDaemon(f.done)
			record := f.record()
			r := f.receipt("apply", "rolled_back", 1, 0)
			if !r.RecoveredOnStartup || r.SnapshotID != first.SnapshotID || record.PID == old.PID || record.ExeIno != expected.Ino || record.ExeDev != expected.Dev {
				t.Fatalf("Case 2c reused the old PID or reopened the swapped binary: %+v %+v", record, r)
			}
			ctx, cancel = context.WithTimeout(context.Background(), time.Second)
			mutation, lateErr = late.Reload(ctx, lkg.YAML)
			cancel()
			if lateErr == nil || mutation.WroteAnyByte || mutation.ResponseReceived {
				t.Fatal("old controller request could reach the replacement PID")
			}
			if held != nil {
				held.assertDiscarded(t)
				f.assertAbsentEndpoint(candidate)
			}
			f.listeners(record.PID, f.a, f.b)
			us1Get(t, us1RouteURL(f.a), origin, "verified-lkg-exit")
			us1Get(t, us1RouteURL(f.b), origin, "verified-lkg-exit")
			f.absent(store.ApplyTxFile)
		})
	}
}

func us2CopyExec(t *testing.T, source, target string) {
	t.Helper()
	in, err := os.Open(source)
	us1Must(t, err)
	defer in.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	us1Must(t, err)
	_, err = io.Copy(out, in)
	us1Must(t, errors.Join(err, out.Close()))
}

func us2RecoverStop(t *testing.T, cli string) {
	f := us2New(t, cli)
	var m us2Metrics
	f.startWithOptions(m.options())
	first := f.apply(1, 0)
	tx := f.pending("stop", first.SnapshotID, true)
	tx.Operation = "core_stop"
	tx.CandidateSnapshotID = ""
	us1Must(t, store.WriteApplyTransaction(f.state, tx))
	r := f.receipt("core_stop", "applied", 0, 0)
	if r.Error != nil || f.stateData().CoreHealth != "stopped" || m.starts.Load() != 1 || m.reloads.Load() != 0 {
		t.Fatalf("a pending stop attempted rollback or live isolation: %+v", r)
	}
	f.absent(core.RuntimeFile)
	f.absent(store.ApplyTxFile)
}

func us2NoPIDMatrix(t *testing.T, cli string) {
	for _, tc := range []struct {
		name, mode string
		prior, lkg bool
	}{
		{"cold_no_lkg", "start", false, false},
		{"cold_with_lkg", "start", false, true},
		{"previously_running_no_lkg", "restart", true, false},
		{"metadata_only_previous_pid_exited", "metadata_only", true, true},
		{"restart_wal_missing_sibling", "restart", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := us2New(t, cli)
			f.start()
			var lkg string
			var old int
			if tc.lkg {
				lkg = f.apply(1, 0).SnapshotID
				old = f.record().PID
				f.stopPID()
			}
			f.stopControl()
			tx := f.pending(tc.mode, lkg, tc.prior)
			tx.AffectedRoutes = []string{"a"}
			us1Must(t, store.WriteApplyTransaction(f.state, tx))
			if tc.prior && tc.lkg {
				entered, resume, pause := us2Paused()
				defer resume()
				f.runWithOptions(Options{beforeLaunch: pause})
				us2Await(t, entered)
				wal := f.wal()
				if wal.ExecMode != "restart" || !wal.PriorCoreRunning || !slices.Equal(wal.AffectedRoutes, []string{"a", "b"}) {
					t.Fatalf("Case 2d launched before the global WAL upgrade: %+v", wal)
				}
				for _, reply := range []us1RPC{f.cliJSON(6, "env", "resolve", "b"), f.cliJSON(6, "run", "b", "--", "/bin/true")} {
					if reply.Error == nil || reply.Error.Details["reason"] != "apply_in_progress" {
						t.Fatalf("Case 2d left the sibling outside the WAL: %+v", reply.Error)
					}
				}
				resume()
				f.waitForDaemon(f.done)
				r := f.receipt("apply", "rolled_back", 1, 0)
				if r.SnapshotID != lkg || !r.RecoveredOnStartup || f.record().PID == old {
					t.Fatalf("Case 2d failed to restore the previous LKG on a new PID: %+v", r)
				}
			} else {
				f.start()
				r := f.receipt("apply", "failed_unrecovered", 0, 0)
				if r.SnapshotID != lkg || !r.RecoveredOnStartup || f.stateData().CoreHealth != "stopped" {
					t.Fatalf("Case 2d did not abort with the core stopped: %+v", r)
				}
				f.absent(core.RuntimeFile)
			}
			f.absent(store.ApplyTxFile)
		})
	}
}

func us2PassiveHealth(t *testing.T, cli string) {
	f := us2New(t, cli)
	f.start()
	f.apply(1, 0)
	beforeState := f.stateData()
	before := f.read(store.ApplyLastFile)
	f.stopControl()
	f.stopPID()
	f.start()
	f.receipt("apply", "applied", 1, 0)
	state := f.stateData()
	if state.CoreHealth != "stopped" || state.CommittedTxID != beforeState.CommittedTxID ||
		state.Generation != beforeState.Generation+1 || !bytes.Equal(before, f.read(store.ApplyLastFile)) {
		t.Fatalf("passive health changed the committed receipt: %+v", state)
	}
	f.absent(store.ApplyTxFile)
}

func us2CacheWipe(t *testing.T, cli string) {
	base := t.TempDir()
	t.Setenv("HOOPA_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(base, "state"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(base, "cache"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(base, "runtime"))
	paths, err := store.ResolvePaths("")
	us1Must(t, err)
	f := us2Open(t, base, paths, cli)
	digest := f.geoData("cache-independent.invalid")
	f.start()
	reply := f.api(http.MethodPost, "/v1/apply", struct{}{}, 200)
	var initial applyResult
	us1Must(t, json.Unmarshal(reply.Data, &initial))
	old := f.record().PID
	f.stopControl()
	f.stopPID()
	us1Must(t, os.RemoveAll(paths.CacheDir))
	f.start()
	reply = f.api(http.MethodPost, "/v1/rollback", struct{}{}, 200)
	var restored rollbackResult
	us1Must(t, json.Unmarshal(reply.Data, &restored))
	if restored.SnapshotID != initial.SnapshotID || restored.Outcome != "rolled_back" || f.record().PID == old {
		t.Fatalf("cache-free rollback failed: %s", reply.Data)
	}
	f.receipt("rollback", "rolled_back", 1, 0)
	f.restrictedGeoData(digest)
	if _, err := os.Stat(paths.CacheDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("rollback recreated the cache: %v", err)
	}
}

func us2DisconnectedClient(t *testing.T, cli string) {
	f := us2New(t, cli)
	dispatched := make(chan struct{})
	var dispatchOnce sync.Once
	var disconnectionEscaped atomic.Bool
	entered, resume, pause := us2Paused()
	defer resume()
	var calls atomic.Int32
	f.startWithOptions(Options{SettlementTimeout: 10 * time.Second, reload: func(ctx context.Context, c *core.Client, data []byte) (core.MutationResult, error) {
		if calls.Add(1) != 1 {
			return c.Reload(ctx, data)
		}
		traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				dispatchOnce.Do(func() { close(dispatched) })
			}
		}})
		result, err := c.Reload(traced, data)
		pause(ctx)
		disconnectionEscaped.Store(ctx.Err() != nil)
		return result, err
	}})
	first := f.apply(1, 0)
	pid := f.record().PID
	foreign := f.occupy()
	f.routes(f.a, f.b, us1Route("c", route.Pinned, "127.0.0.1", us2Port(foreign), us2First))
	ctx, disconnect := context.WithCancel(context.Background())
	defer disconnect()
	done := f.asyncApply(ctx, struct{}{})
	us2Await(t, dispatched)
	disconnect()
	if result := us2AwaitResponse(t, done); !errors.Is(result.err, context.Canceled) {
		t.Fatalf("client was not disconnected after dispatch: %+v", result)
	}
	us2Await(t, entered)
	resume()
	r := f.receipt("apply", "rolled_back", 0, 2)
	state := f.stateData()
	if disconnectionEscaped.Load() || r.RecoveredOnStartup || r.SnapshotID != first.SnapshotID || r.TxID != state.CommittedTxID ||
		state.ActiveSnapshotID != first.SnapshotID || state.CoreHealth != "healthy" || r.Error.Code != "apply_rolled_back" {
		t.Fatalf("client disconnect prevented verified settlement: %+v %+v", r, state)
	}
	f.listeners(pid, f.a, f.b)
	f.assertForeign(foreign)
	f.absent(store.ApplyTxFile)
}

func us2DryRunShutdown(t *testing.T, cli string) {
	f := us2New(t, cli)
	validating, validatorDone := make(chan struct{}), make(chan struct{})
	f.startWithOptions(Options{ValidateExec: func(ctx context.Context, _, _, _ *os.File) ([]byte, error) {
		defer close(validatorDone)
		cmd := exec.CommandContext(ctx, "/bin/sleep", "30")
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		close(validating)
		return nil, cmd.Wait()
	}})
	filterTelemetryClose := func(tree map[string]string) map[string]string {
		out := make(map[string]string, len(tree))
		for k, v := range tree {
			// Closing daemon-owned SQLite WAL on stopControl checkpoints and
			// removes -wal/-shm sidecars (updating state dir mtime); telemetry-ro.db
			// and all runtime/snapshot/tx files MUST stay byte- and mtime-identical.
			if k == f.paths.StateDir ||
				k == filepath.Join(f.paths.StateDir, "telemetry.db") ||
				k == filepath.Join(f.paths.StateDir, "telemetry.db-wal") ||
				k == filepath.Join(f.paths.StateDir, "telemetry.db-shm") {
				continue
			}
			out[k] = v
		}
		return out
	}
	before := filterTelemetryClose(us2StateTree(t, f.paths.StateDir))
	done := f.asyncApply(context.Background(), map[string]bool{"dry_run": true})
	us2Await(t, validating)
	started := time.Now()
	f.stopControl()
	if elapsed := time.Since(started); elapsed > 4*time.Second {
		t.Fatalf("shutdown waited %v for validation", elapsed)
	}
	us2Await(t, validatorDone)
	got := us2AwaitResponse(t, done)
	if got.err != nil || got.status != http.StatusServiceUnavailable || got.reply.Error == nil || got.reply.Error.Code != "daemon_stopping" {
		t.Fatalf("dry-run did not return daemon_stopping on shutdown: %+v", got)
	}
	if after := filterTelemetryClose(us2StateTree(t, f.paths.StateDir)); !reflect.DeepEqual(before, after) {
		t.Fatalf("canceled dry-run changed state:\nbefore: %v\nafter:  %v", before, after)
	}
}

func TestUnitDaemonApplyLastDraining(t *testing.T) {
	for _, tc := range []struct {
		name, walState, pending string
		committed, receipt      bool
		status                  int
	}{
		{name: "empty", status: 200},
		{name: "settled_receipt", receipt: true, status: 200},
		{name: "retained_receipt", walState: "isolation_unverified", committed: true, receipt: true, status: 200},
		{name: "uncommitted_wal", walState: "applying", status: 503},
		{name: "unwritten_receipt", walState: "committing", committed: true, status: 503},
		{name: "state_directory_sync", pending: "state", status: 503},
		{name: "unconfirmed_w1", pending: "w1", status: 503},
		{name: "unconfirmed_w2", pending: "w2", status: 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, boot := unitServer(t)
			s.discovery.Token = "test-token"
			s.shutdown.draining = true
			s.opts.stateIO = func(name string, op stateFileOperation, _ func() error) error {
				t.Errorf("draining read tried state operation %d on %s", op, name)
				return unix.EIO
			}
			tx := store.ApplyTransaction{TxID: "1111111111111111", Operation: "apply", ExecMode: "start", State: tc.walState, BootID: boot}
			if tc.walState != "" {
				us1Must(t, store.WriteApplyTransaction(s.state, tx))
			}
			if tc.committed {
				s.current.CommittedTxID = tx.TxID
				us1Must(t, s.state.WriteJSONAtomic(store.RuntimeStateFile, s.current))
			}
			if tc.receipt {
				us1Must(t, store.WriteApplyLastRecord(s.state, store.ApplyLastRecord{TxID: tx.TxID, Operation: tx.Operation}))
			}
			switch tc.pending {
			case "state":
				s.pendingStateDirSync = true
			case "w1":
				s.unconfirmedW1TxID = tx.TxID
			case "w2":
				s.w2DirSyncPendingTxID.Store(&tx.TxID)
			}
			before := us2StateTree(t, s.paths.StateDir)
			request := httptest.NewRequest(http.MethodGet, us2Last, nil)
			request.Header.Set("Authorization", "Bearer "+s.discovery.Token)
			response := httptest.NewRecorder()
			s.handler().ServeHTTP(response, request)
			var result us1RPC
			us1Must(t, json.Unmarshal(response.Body.Bytes(), &result))
			if response.Code != tc.status {
				t.Fatalf("draining receipt returned HTTP %d, want %d: %s", response.Code, tc.status, response.Body)
			}
			if tc.status == 503 {
				if result.Error == nil || result.Error.Code != "daemon_stopping" {
					t.Fatalf("pending receipt returned the wrong error: %s", response.Body)
				}
			} else {
				var data struct {
					HasRecord bool                   `json:"has_record"`
					Record    *store.ApplyLastRecord `json:"record"`
				}
				us1Must(t, json.Unmarshal(result.Data, &data))
				if data.HasRecord != tc.receipt || (data.Record != nil) != tc.receipt || (tc.receipt && data.Record.TxID != tx.TxID) {
					t.Fatalf("clean draining read returned an unexpected receipt: %s", result.Data)
				}
			}
			if after := us2StateTree(t, s.paths.StateDir); !reflect.DeepEqual(before, after) {
				t.Fatal("draining receipt request changed state")
			}
		})
	}
}
