package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/deps"
	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

// newRingLabWithOptions publishes routes and starts Mihomo. Start just the
// synthetic control server here, retaining the same peer and plugin binaries.
func newInboundServiceLab(t *testing.T) *ringLab {
	t.Helper()
	if testing.Short() || labRingModCache() == "" && (os.Getenv("HOOPA_RING_BIN") == "" || os.Getenv("HOOPA_RING_LAB_CONTROL_BIN") == "") {
		t.Skip("multi-process Ring lab requires offline plugin cache or binaries")
	}
	if runtime.GOOS == "linux" {
		ifaces, err := net.Interfaces()
		us1Must(t, err)
		if len(ifaces) != 1 || ifaces[0].Name != "lo" || ifaces[0].Flags&net.FlagUp == 0 {
			t.Skip("requires a loopback-only network namespace")
		}
		t.Log("isolation=netns-lo-only")
	}
	l := &ringLab{pluginBin: labBuild(t, binselect.RingTool)}
	control := exec.Command(labBuild(t, "hoopa-ring-lab-control"), "--gate-peers=n-phone")
	stdin, err := control.StdinPipe()
	us1Must(t, err)
	stdout, err := control.StdoutPipe()
	us1Must(t, err)
	control.Stderr = os.Stderr
	us1Must(t, control.Start())
	t.Cleanup(func() {
		stdin.Close()
		timer := time.AfterFunc(6*time.Second, func() { control.Process.Kill() })
		defer timer.Stop()
		if err := control.Wait(); err != nil {
			t.Errorf("lab control exit: %v", err)
		}
	})
	us1Must(t, json.NewDecoder(stdout).Decode(l))
	for _, raw := range []string{l.Control, l.Admin} {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() != "127.0.0.1" || u.User != nil {
			t.Fatal("expected loopback lab endpoints")
		}
	}
	if len(l.Peers) != 2 {
		t.Fatal("expected only fixed peers before first enrollment")
	}

	home := canonicalTempDir(t)
	paths, err := store.ResolvePaths(home)
	us1Must(t, err)
	l.us1Fixture = &us1Fixture{t: t, home: home, paths: paths, cli: labBuild(t, "hoopa"),
		client: &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 15 * time.Second}}
	// Only absolute lab binaries are available. Even setup must observe a
	// missing optional core on hosts that have a system-wide installation.
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOOPA_MIHOMO_BIN", "")
	setup := us5Decode[struct {
		Created      bool        `json:"config_created"`
		Initialized  bool        `json:"ring_state_initialized"`
		Dependencies deps.Report `json:"dependencies"`
	}](t, l.cliJSON(0, "setup"))
	missing := slices.ContainsFunc(setup.Dependencies.Binaries, func(b deps.Binary) bool {
		return b.Name == "mihomo" && !b.Required && b.Status == "missing"
	})
	if !setup.Created || !setup.Initialized || !missing {
		t.Fatal("setup did not create a fresh Ring home without Mihomo")
	}
	l.state, err = store.OpenRoot(paths.StateDir, false)
	us1Must(t, err)
	t.Cleanup(func() { l.state.Close() })
	return l
}

// The shared Darwin audit requires a core PID. Here only the plugin exists.
func auditInboundPlugin(t *testing.T, pid int) {
	t.Helper()
	if runtime.GOOS != "darwin" {
		return
	}
	rows, err := exec.Command("/usr/sbin/lsof", "-nP", "-a", "-i", "-p", strconv.Itoa(pid), "-Fn").Output()
	us1Must(t, err)
	seen := false
	for line := range strings.SplitSeq(string(rows), "\n") {
		if _, remote, ok := strings.Cut(line, "->"); ok {
			ap, err := netip.ParseAddrPort(remote)
			if err != nil || !ap.Addr().Unmap().IsLoopback() {
				t.Fatal("non-loopback socket in inbound lab")
			}
			seen = true
		}
	}
	if !seen {
		t.Fatal("empty inbound lab socket audit")
	}
	t.Log("isolation=loopback-control+socket-audit")
}

func TestUS3RingGateRelayInboundServiceWithoutMihomo(t *testing.T) {
	l := newInboundServiceLab(t)
	target := startLabGateTarget(t, "INBOUND")
	ports := us1Ports(t, 3)
	servicePort := ports[2]
	declare := func(port uint16) {
		t.Helper()
		lock, err := l.paths.LockConfig(true)
		us1Must(t, err)
		defer lock.Close()
		cfg := store.DefaultConfig()
		cfg.Core.ControllerListen, cfg.Daemon.Listen = us1Addr(ports)
		us1Must(t, store.WriteConfig(lock.Root(), cfg))
		us1Must(t, lock.Root().WriteFileAtomic(store.RingConfigFile, fmt.Appendf(nil, `schema_version: v2
mode: inbound-only
node: {hostname: h}
inbound:
  services:
    echo: {protocol: tcp, port: %d, target: "%s", allow_peers: [n-phone], resume: when-authorized}
`, port, target.addr), store.PrivateFileMode))
	}
	declare(ports[1]) // Deliberately collide with the control API.

	manager := make(chan *ring.Manager, 1)
	l.startWithOptions(Options{
		ringLab: true, RingPluginBinary: l.pluginBin, RingSkipCatalogPin: true,
		RingLabControlURL: l.Control, RingLabControlCAPEM: l.CA,
		onRingServer: func(s *Server) { manager <- s.ring },
		beforeLaunch: func(context.Context) { t.Error("unexpected Mihomo launch") },
		reload: func(context.Context, *core.Client, []byte) (core.MutationResult, error) {
			t.Error("unexpected Mihomo reload")
			return core.MutationResult{}, errors.New("no core")
		},
	})
	t.Cleanup(l.stopControl)
	m := <-manager
	if m == nil {
		t.Fatal("missing Ring manager after setup")
	}
	plan := func() ring.IngressPlan {
		t.Helper()
		return us5Decode[ring.IngressPlan](t, l.cliJSON(0, "ring", "service", "plan", "echo"))
	}
	us5Error(t, l.cliJSON(3, "ring", "apply"), "reserved_port")
	declare(servicePort)
	if p := plan(); p.Committed || p.CommittedRevision != 0 || p.PlanDigest != "" || p.Reason != "config_uncommitted" {
		t.Fatal("failed publication authorized an uncommitted declaration")
	}
	commit := us5Decode[configPlanData](t, l.cliJSON(0, "ring", "apply"))
	if commit.Revision == nil || *commit.Revision != 1 || !store.IsSHA256(commit.Committed) || commit.Committed != commit.Desired || !commit.CoreReady || commit.CoreRequired || commit.Global {
		t.Fatalf("expected first standalone inbound commit: %+v", commit)
	}
	if s := m.Snapshot(); s.PluginPID != 0 || s.Binding.Valid() || s.AuthGeneration != 0 {
		t.Fatal("standalone commit enrolled or started Ring")
	}

	// No Tailnet is preconfigured. Confirm only this synthetic candidate,
	// using the exact operation that first observed it.
	candidate := us5Decode[ring.LoginResult](t, l.cliJSON(0, "ring", "login"))
	if candidate.State == "pending" {
		id := candidate.ID
		v2MihomoEventually(t, "synthetic login candidate", func() bool { return m.Snapshot().Phase == "needs_confirmation" })
		candidate = us5Decode[ring.LoginResult](t, l.cliJSON(0, "ring", "login"))
		if candidate.ID != id {
			t.Fatal("login operation changed before confirmation")
		}
	}
	if candidate.State != "needs_confirmation" || !candidate.ConfirmationRequired || candidate.ID == "" ||
		candidate.TailnetID != "tn-example" || candidate.MagicDNSSuffix != "lab-example.ts.net" {
		t.Fatalf("unexpected synthetic login candidate state %q", candidate.State)
	}
	if s := m.Snapshot(); s.Binding.Valid() || s.Effective != (wire.Capabilities{}) {
		t.Fatal("unconfirmed login granted access")
	}
	l.cliJSON(0, "ring", "login", "--confirm-tailnet", candidate.TailnetID, "--operation-id", candidate.ID)
	identity := l.identity()
	if snap := m.Snapshot(); snap.Phase != "stopped" || snap.Effective != (wire.Capabilities{}) {
		t.Fatalf("AuthN-only login started Ring: phase=%s effective=%+v", snap.Phase, snap.Effective)
	}
	l.cliJSON(0, "ring", "up", "--mode", "inbound-only", "--for", "1h")
	inbound := wire.Capabilities{Inbound: true}
	first := plan()
	if first.Capabilities != inbound || first.Authorization != "manual" || first.Approved || !store.IsSHA256(first.PlanDigest) ||
		!first.Deadline.After(time.Now()) || first.Deadline.After(time.Now().Add(2*time.Hour)) || !first.RotateAt.IsZero() {
		t.Fatalf("first login authorization=%q deadline=%v reason=%q", first.Authorization, first.Deadline, first.Reason)
	}
	l.cliJSON(0, "ring", "up")
	l.cliJSON(0, "ring", "status", "--require-ready")
	continuous := plan()
	if continuous.Capabilities != inbound || continuous.Authorization != "continuous" || continuous.Approved ||
		continuous.ExpectedAuthGeneration <= first.ExpectedAuthGeneration || !continuous.Deadline.After(first.Deadline) ||
		continuous.RotateAt.IsZero() || !store.IsSHA256(continuous.PlanDigest) {
		t.Fatalf("template authorization=%q deadline=%v reason=%q", continuous.Authorization, continuous.Deadline, continuous.Reason)
	}
	us5Error(t, l.cliJSON(6, labServiceApproval("enable", first)...), "auth_generation_conflict")
	expired := continuous
	expired.ExpiresAt = time.Now().UTC().Add(-time.Second)
	us5Error(t, l.cliJSON(6, labServiceApproval("enable", expired)...), "plan_expired")
	if code, _ := l.gateFetch("n-phone", servicePort); code != http.StatusBadGateway || len(m.Snapshot().Inbound.ActiveLeases) != 0 || target.hits.Load() != 0 {
		t.Fatal("stale plan or template activation opened the service")
	}
	op := us5Decode[ring.IngressOperation](t, l.cliJSON(0, labServiceApproval("enable", continuous)...))
	if op.State != "succeeded" || op.LeaseID == "" || !op.Deadline.After(time.Now()) || op.Deadline.After(continuous.Deadline) {
		t.Fatalf("service enable state=%q reason=%q", op.State, op.Reason)
	}
	if code, body := l.gateFetch("n-phone", servicePort); code != http.StatusOK || body != "INBOUND" || target.hits.Load() != 1 {
		t.Fatalf("inbound-only service fetch: HTTP %d body=%q", code, body)
	}
	s := m.Snapshot()
	if s.Effective != inbound || s.PluginPID <= 0 || l.identity() != identity {
		t.Fatal("first enable changed capabilities or managed identity")
	}
	auditInboundPlugin(t, s.PluginPID)
	l.cliJSON(0, "ring", "service", "pause", "echo")
	if rt, err := core.ReadRuntime(l.state); err != nil || rt != nil {
		t.Fatalf("unexpected Mihomo runtime or read failure: %v", err)
	}
	if _, err := store.ReadCoreSecret(l.state); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected absent core secret: %v", err)
	}
}
