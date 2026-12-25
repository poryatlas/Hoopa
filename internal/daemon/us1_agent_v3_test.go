package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

// The stand-in uses the selected profile's proxy, prints only the endpoint
// and mock response, then exits before the Go test driver can write stdout.
func v3AgentFixture(t *testing.T, target string) {
	t.Helper()
	proxy := os.Getenv("HTTP_PROXY")
	switch target {
	case "node", "custom-node":
		proxy = os.Getenv("GLOBAL_AGENT_HTTP_PROXY")
	case "custom-env":
		proxy = os.Getenv("CUSTOM_PROXY")
	}
	if os.Getenv("HOOPA_ROUTE") != "work" || !strings.HasPrefix(proxy, "http://127.0.0.1:") || proxy != os.Getenv("HTTP_PROXY") {
		t.Fatal("invalid managed child environment")
	}
	res, err := us1Through(proxy).Get("http://upstream.invalid/agent")
	us1Must(t, err)
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	us1Must(t, err)
	if res.StatusCode != 200 {
		t.Fatalf("unexpected agent response HTTP %d", res.StatusCode)
	}
	fmt.Printf("%s %s", proxy, body)
	os.Exit(0)
}

func TestV3US1AgentMihomo(t *testing.T) {
	if target := os.Getenv("HOOPA_V3_AGENT_FIXTURE"); target != "" {
		v3AgentFixture(t, target)
		return
	}

	f := us1NewFixture(t)
	first, second, sibling := us1MockProxy(t, "first"), us1MockProxy(t, "second"), us1MockProxy(t, "stream")
	ports := us1Ports(t, 5)
	f.cfg.Core.ControllerListen, f.cfg.Daemon.Listen = us1Addr(ports)
	f.cfg.Env.Profiles = map[string]store.EnvProfile{
		"custom-env": {
			ResidentWarning: true,
			ExtraEnv:        map[string]string{"CUSTOM_PROXY": "{{proxy_url}}"},
		},
		"custom-node": {
			Extends:         "node",
			ResidentWarning: true,
			ExtraEnv:        map[string]string{"CUSTOM_PROXY": "{{proxy_url}}"},
		},
	}
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	work := us1Route("work", route.Pinned, "127.0.0.1", ports[2], "fixture::first", "fixture::second")
	persistent := us1Route("persistent", route.Pinned, "127.0.0.1", ports[3], "fixture::sibling")
	f.routes(work, persistent)
	f.subscription("", map[string]*us1Upstream{"first": first, "second": second, "sibling": sibling})
	f.policy()
	f.start()
	f.apply(1, 0)

	exe, err := os.Executable()
	us1Must(t, err)
	type launch struct {
		Command string
		Args    []string
	}
	targets := []string{"generic", "node", "custom-env", "custom-node"}
	saved := make(map[string]launch)
	for _, target := range targets {
		var data struct{ Snippet string }
		var cfg launch
		us1Must(t, json.Unmarshal(f.cliJSON(0, "env", "show", work.Name, "--target", target, "--launch").Data, &data))
		us1Must(t, json.Unmarshal([]byte(data.Snippet), &cfg))
		want := []string{"--home", f.home, "run", work.Name, "--target", target, "--", "<command>"}
		if cfg.Command != f.cli || !slices.Equal(cfg.Args, want) {
			t.Fatalf("unexpected launch template %q", data.Snippet)
		}
		cfg.Args = append(cfg.Args[:len(cfg.Args)-1], exe, "-test.run=^TestV3US1AgentMihomo$")
		saved[target] = cfg
	}

	otherHome := t.TempDir()
	replay := func(stage, endpoint, label string, receiver *us1Upstream) {
		t.Helper()
		for _, target := range targets {
			before := receiver.request.Load()
			total := first.request.Load() + second.request.Load() + sibling.request.Load()
			cfg := saved[target]
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			cmd := exec.CommandContext(ctx, cfg.Command, cfg.Args...)
			cmd.Dir = otherHome
			cmd.Env = []string{"HOOPA_HOME=" + otherHome, "HOOPA_V3_AGENT_FIXTURE=" + target, "GORACE=atexit_sleep_ms=0"}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			cancel()
			wantSilent := target == "generic" || target == "node"
			if err != nil || string(out) != endpoint+" "+label+"\n" || wantSilent != (stderr.Len() == 0) {
				t.Fatalf("%s %s: expected %s %s, got %q stderr %q err %v", stage, target, endpoint, label, out, &stderr, err)
			}
			if receiver.request.Load() != before+1 || first.request.Load()+second.request.Load()+sibling.request.Load() != total+1 {
				t.Fatalf("%s %s: expected exactly one request at %s", stage, target, label)
			}
		}
	}

	original := us1RouteURL(work)
	replay("initial", original, "first", first)
	work.ListenPort = ports[4]
	f.routes(work, persistent)
	replay("pending port", original, "first", first)
	f.apply(0, 1)
	published := us1RouteURL(work)
	replay("new port", published, "first", first)

	// Keep B's original TCP stream open while all six new launches on A
	// follow a selector change, then switch A back before editing its filter.
	stream, reader := us1Stream(t, us1RouteURL(persistent), "http://stream.invalid/stream", sibling)
	defer stream.Body.Close()
	pid := f.record().PID
	f.cliJSON(0, "select", work.Name, "2")
	sibling.chunks <- "during\n"
	us1Line(t, reader, "during\n")
	replay("selector", published, "second", second)
	f.cliJSON(0, "select", work.Name, "1")
	sibling.chunks <- "after\n"
	us1Line(t, reader, "after\n")
	if sibling.streams.Load() != 1 || f.record().PID != pid {
		t.Fatal("selector change disrupted the sibling stream or restarted the core")
	}
	stream.Body.Close()

	work.Filter.Nodes = []string{"fixture::second"}
	f.routes(work, persistent)
	replay("pending binding", published, "first", first)
	last := f.apply(0, 1)
	replay("new binding", published, "second", second)

	// A foreign listener prevents activation and forces a verified restore
	// of the previous endpoint and upstream.
	foreign, err := net.Listen("tcp4", "127.0.0.1:0")
	us1Must(t, err)
	defer foreign.Close()
	work.ListenPort = foreign.Addr().(*net.TCPAddr).AddrPort().Port()
	work.Filter.Nodes = []string{"fixture::first"}
	f.routes(work, persistent)
	if failure := f.cliJSON(7, "apply").Error; failure == nil || failure.Code != "apply_rolled_back" {
		t.Fatalf("expected verified rollback: %+v", failure)
	}
	state, err := store.ReadRuntimeState(f.state, f.paths.ConfigDir)
	us1Must(t, err)
	if state.CoreHealth != "healthy" || state.ActiveSnapshotID != last.SnapshotID || state.Routes[work.Name].ProxyURL != published {
		t.Fatal("restore did not publish the verified last-known-good binding")
	}
	replay("rollback", published, "second", second)
	pid = f.record().PID
	f.stopControl()
	f.cliJSON(4, "apply")
	replay("daemon absent", published, "second", second)
	if f.record().PID != pid {
		t.Fatal("daemon-independent replay replaced the core")
	}
}
