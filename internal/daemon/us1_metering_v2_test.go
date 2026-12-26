package daemon

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/policy"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func TestV2US1MeteringMihomoScenarioA(t *testing.T) {
	f := us1NewFixture(t)
	payload := strings.Repeat("0123456789abcdef", 2048)
	directStream, proxiedStream := make(chan string), make(chan string)
	burstStarted, releaseFirstBurst := make(chan struct{}), make(chan struct{})
	releaseBurst := sync.OnceFunc(func() { close(releaseFirstBurst) })
	defer releaseBurst()
	var originRequests atomic.Int64
	var burstRequests atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originRequests.Add(1)
		switch r.URL.Path {
		case "/burst":
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != payload {
				http.Error(w, "bad request payload", http.StatusBadRequest)
				return
			}
			if burstRequests.Add(1) == 1 {
				close(burstStarted)
				select {
				case <-releaseFirstBurst:
				case <-r.Context().Done():
					return
				}
			}
			io.WriteString(w, payload)
		case "/direct", "/proxied":
			chunks := directStream
			if r.URL.Path == "/proxied" {
				chunks = proxiedStream
			}
			io.WriteString(w, "!")
			w.(http.Flusher).Flush()
			for {
				select {
				case chunk, ok := <-chunks:
					if !ok {
						return
					}
					if _, err := io.WriteString(w, chunk); err != nil {
						return
					}
					w.(http.Flusher).Flush()
				case <-r.Context().Done():
					return
				}
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(origin.Close)
	proxy, proxyRequests := v2MihomoTunnel(t, origin.Listener.Addr().String())
	originURL, err := url.Parse(origin.URL)
	us1Must(t, err)
	proxiedURL := "http://localhost:" + originURL.Port()

	ports := us1Ports(t, 4)
	f.cfg.Core.ControllerListen, f.cfg.Daemon.Listen = us1Addr(ports)
	sampleMS, publishSec := 100, 1
	f.cfg.Metering = &store.MeteringConfig{SampleIntervalMS: &sampleMS, PublishIntervalSec: &publishSec}
	us1Must(t, store.WriteConfig(f.input, f.cfg))

	pinned := us1Route("pin-us", route.Pinned, "127.0.0.1", ports[2], "metering::local")
	overseas := us1Route("overseas", route.RuleRouted, "127.0.0.1", ports[3], "metering::local")
	pinned.Subscriptions, overseas.Subscriptions = []string{"metering"}, []string{"metering"}
	external := route.Route{Name: "domestic", Type: route.External, ProxyURL: proxy.URL}
	f.routes(pinned, overseas, external)
	policyConfig := policy.RoutingPolicy{
		SchemaVersion: "v1",
		GFWList:       policy.GFWListConfig{Fetch: store.FetchConfig{Mode: "direct"}},
		Blacklist:     []policy.Rule{{Type: "domain", Value: "localhost"}},
	}
	us1WriteYAML(t, f.input, "routing.yaml", policyConfig)
	proxyAddr := proxy.Listener.Addr().(*net.TCPAddr)
	source := filepath.Join(f.home, "metering-source.yaml")
	us1Must(t, os.WriteFile(source, fmt.Appendf(nil,
		"proxies: [{name: local, type: http, server: %s, port: %d}]\n", proxyAddr.IP, proxyAddr.Port), 0600))
	f.cliJSON(0, "sub", "add", "metering", "--file", source)

	daemon := v2MihomoStartDaemon(t, f)
	fresh := v2MihomoCLIUsage(t, f, "summary", "--compare")
	if fresh.HasObservations || fresh.Window.Coverage != "incomplete" || fresh.Totals.TotalBytes != 0 {
		t.Fatalf("uninstalled metering coverage: %+v", fresh)
	}
	first := f.apply(1, 0)
	process := f.record()
	controller := v2MihomoController(t, f, process)
	segment := v2MihomoSegment(t, f, process.PID)

	before := v2MihomoQuiesced(t, controller)
	initial := v2MihomoAwaitUsage(t, f, v2MihomoCounts(before))
	pinClient := us1Through(us1RouteURL(pinned))
	ruleClient := us1Through(us1RouteURL(overseas))
	const requests = 240
	fast := 0
	v2MihomoStream(t, f, controller, ruleClient, origin.URL+"/direct", directStream, payload, "direct", func(send func()) {
		type burstResult struct {
			fast int
			err  error
		}
		done := make(chan burstResult, 1)
		go func() {
			var result burstResult
			defer func() { done <- result }()
			for range requests {
				elapsed, err := v2MihomoPostResult(pinClient, origin.URL, payload)
				if err != nil {
					result.err = err
					return
				}
				if elapsed < 50*time.Millisecond {
					result.fast++
				}
			}
		}()
		select {
		case <-burstStarted:
		case result := <-done:
			t.Fatalf("burst ended before overlapping the steady stream: %v", result.err)
		case <-time.After(5 * time.Second):
			t.Fatal("burst did not reach the origin")
		}
		v2MihomoAssertActiveTransfer(t, f, controller, send, "direct stream during burst")
		releaseBurst()
		for range 4 {
			send()
		}
		select {
		case result := <-done:
			us1Must(t, result.err)
			fast = result.fast
		case <-time.After(15 * time.Second):
			t.Fatal("timed out waiting for the 240-request burst")
		}
	})
	if fast < 200 || proxyRequests.Load() != requests || burstRequests.Load() != requests || originRequests.Load() != requests+1 {
		t.Fatalf("burst delivered %d sub-50ms requests, %d proxy tunnels and %d burst calls out of %d (%d total origin calls)",
			fast, proxyRequests.Load(), burstRequests.Load(), requests, originRequests.Load())
	}
	afterBurst := v2MihomoQuiesced(t, controller)
	burstBytes := v2MihomoCounts(afterBurst).minus(v2MihomoCounts(before))
	payloadBytes := int64(requests * len(payload))
	if burstBytes.up*100 < payloadBytes*95 || burstBytes.down*100 < payloadBytes*95 {
		t.Fatalf("burst captured %+v, want at least 95%% of %d payload bytes in each direction", burstBytes, payloadBytes)
	}
	v2MihomoAwaitUsage(t, f, v2MihomoCounts(afterBurst))
	burst := v2MihomoCLIUsage(t, f, "summary", "--compare")
	v2MihomoAssertCounts(t, burst, v2MihomoCounts(before).plus(burstBytes))
	meteredBurst := v2MihomoBytes{burst.Totals.UploadBytes - initial.Totals.UploadBytes,
		burst.Totals.DownloadBytes - initial.Totals.DownloadBytes}
	if meteredBurst != burstBytes {
		t.Fatalf("metered burst %+v differs from independent Mihomo delta %+v", meteredBurst, burstBytes)
	}
	if burst.Window.Coverage != "incomplete" || burst.Comparison == nil ||
		burst.Comparison.CurrentCompleted.Coverage != "incomplete" || burst.Comparison.CurrentCompleted.TotalBytes != 0 ||
		burst.Comparison.PreviousCompleted.Coverage != "incomplete" || burst.Comparison.PreviousCompleted.TotalBytes != 0 {
		t.Fatalf("first day or pre-install comparison fabricated coverage: %+v (%+v)", burst, burst.Comparison)
	}
	t.Logf("burst: %d/%d sub-50ms requests, Mihomo deltas upload=%d download=%d, %d payload bytes per direction",
		fast, requests, burstBytes.up, burstBytes.down, payloadBytes)

	daemon.kill(t)
	daemon = v2MihomoStartDaemon(t, f)
	v2MihomoAwaitUsage(t, f, v2MihomoCounts(afterBurst))
	v2MihomoAwaitPublished(t, f, "crash replay checkpoint", func(r *meter.OfflineReader) bool {
		var n int
		us1Must(t, r.DB().QueryRow("SELECT COUNT(*) FROM telemetry_gaps WHERE segment_id = ? AND reason = 'daemon_downtime'", segment).Scan(&n))
		return n == 1
	})
	replayed := v2MihomoCLIUsage(t, f, "summary")
	if !reflect.DeepEqual(replayed.Totals, burst.Totals) || v2MihomoSegment(t, f, process.PID) != segment {
		t.Fatalf("crash replay changed metered totals or segment: before=%+v after=%+v", burst.Totals, replayed.Totals)
	}

	v2MihomoStream(t, f, controller, ruleClient, proxiedURL+"/proxied", proxiedStream, payload, "proxied", nil)
	if proxyRequests.Load() != requests+1 || originRequests.Load() != requests+2 {
		t.Fatalf("expected one direct and one proxied steady transfer, got proxy=%d origin=%d",
			proxyRequests.Load()-requests, originRequests.Load()-requests)
	}
	beforeReload := v2MihomoCounts(v2MihomoQuiesced(t, controller))
	v2MihomoAwaitUsage(t, f, beforeReload)
	routeData := f.cliJSON(0, "usage", "by-route").Data
	var byRoute meter.UsageResponse
	us1Must(t, json.Unmarshal(routeData, &byRoute))
	v2MihomoAssertRoutes(t, byRoute, int64(len(payload)))
	v2MihomoAssertExternal(t, routeData)
	v2MihomoAssertBreakdowns(t, f, beforeReload, int64(len(payload)))

	overseas.Description = "updated route metadata"
	f.routes(pinned, overseas, external)
	policyConfig.Blacklist = append(policyConfig.Blacklist, policy.Rule{Type: "ip_cidr", Value: "127.0.0.1/32"})
	us1WriteYAML(t, f.input, "routing.yaml", policyConfig)
	reload := f.apply(0, 1)
	if reload.SnapshotID == first.SnapshotID || f.record().ProcessIdentity != process.ProcessIdentity {
		t.Fatalf("hot apply failed to publish a different snapshot on the same core: %+v", reload)
	}
	v2MihomoPost(t, ruleClient, origin.URL, payload)
	if proxyRequests.Load() != requests+2 {
		t.Fatal("hot-reloaded rule did not send the formerly direct target through the proxy")
	}
	afterReload := v2MihomoCounts(v2MihomoQuiesced(t, controller))
	reloaded := v2MihomoAwaitUsage(t, f, afterReload)
	if delta := afterReload.minus(beforeReload); delta.up <= 0 || delta.down <= 0 || v2MihomoSegment(t, f, process.PID) != segment {
		t.Fatalf("hot reload changed segment or broke counter monotonicity: before=%+v after=%+v", beforeReload, afterReload)
	}
	v2MihomoAssertNoNegative(t, f, reloaded)

	f.cliJSON(0, "core", "restart")
	replacement := f.record()
	if replacement.ProcessIdentity == process.ProcessIdentity {
		t.Fatal("core restart retained the old process identity")
	}
	controller = v2MihomoController(t, f, replacement)
	replacementSegment := v2MihomoSegment(t, f, replacement.PID)
	if replacementSegment == segment || v2MihomoCounts(v2MihomoQuiesced(t, controller)) != (v2MihomoBytes{}) {
		t.Fatalf("core restart did not start a clean segment: old=%d new=%d", segment, replacementSegment)
	}
	restarted := v2MihomoAwaitUsage(t, f, afterReload)
	if gap := v2MihomoFindGap(t, restarted, "core_replaced_tail"); gap.GapUploadBytes != nil || gap.GapDownloadBytes != nil ||
		gap.ContinuousUpload || gap.ContinuousDownload || !restarted.Totals.UnseenTailUnknown {
		t.Fatalf("replacement did not disclose the old core's unknown tail: %+v", gap)
	}
	v2MihomoPost(t, pinClient, origin.URL, payload)
	downtimeStart := v2MihomoCounts(v2MihomoQuiesced(t, controller))
	preGap := afterReload.plus(downtimeStart)
	preGapUsage := v2MihomoAwaitUsage(t, f, preGap)
	v2MihomoAssertNoNegative(t, f, preGapUsage)
	priorGapBytes := preGapUsage.Totals.GapIncludedBytes

	daemon.stop(t, f)
	midnight := time.Now().UTC().Truncate(24 * time.Hour)
	v2MihomoBackdateCheckpoint(t, f, replacementSegment, midnight)
	for range 3 {
		v2MihomoPost(t, pinClient, origin.URL, payload)
	}
	downtimeEnd := v2MihomoCounts(v2MihomoQuiesced(t, controller))
	if delta := downtimeEnd.minus(downtimeStart); delta.up <= 0 || delta.down <= 0 {
		t.Fatalf("Mihomo did not forward traffic during downtime: %+v", delta)
	}
	daemon = v2MihomoStartDaemon(t, f)
	v2MihomoAwaitPublished(t, f, "midnight gap committed after restart", func(r *meter.OfflineReader) bool {
		var n int
		us1Must(t, r.DB().QueryRow(`
			SELECT COUNT(*) FROM telemetry_gaps WHERE segment_id = ? AND reason = 'daemon_downtime'
			  AND start_at < ? AND end_at >= ?`, replacementSegment, meter.FormatTimestamp(midnight), meter.FormatTimestamp(midnight)).Scan(&n))
		return n == 1
	})
	v2MihomoAssertPartialGap(t, v2MihomoLiveUsage(t, f), v2MihomoBytes{}, downtimeStart, downtimeEnd, 0)
	if f.record().ProcessIdentity != replacement.ProcessIdentity || v2MihomoSegment(t, f, replacement.PID) != replacementSegment {
		t.Fatal("daemon restart failed to adopt the still-forwarding core and segment")
	}
	v2MihomoPost(t, pinClient, origin.URL, payload)
	postGap := v2MihomoCounts(v2MihomoQuiesced(t, controller)).minus(downtimeEnd)
	today := v2MihomoAwaitUsage(t, f, postGap)
	gap := v2MihomoAssertPartialGap(t, today, postGap, downtimeStart, downtimeEnd, 0)
	startAt, err := meter.ParseTimestamp(gap.StartAt)
	us1Must(t, err)
	endAt, err := meter.ParseTimestamp(gap.EndAt)
	us1Must(t, err)
	if !startAt.Before(midnight) || endAt.Before(midnight) {
		t.Fatalf("downtime did not straddle UTC midnight %s: %+v", midnight, gap)
	}
	for _, window := range []string{"week", "month"} {
		report := v2MihomoCLIUsage(t, f, "summary", "--window", window)
		windowStart, err := meter.ParseTimestamp(report.Window.StartAt)
		us1Must(t, err)
		if windowStart.After(startAt) {
			// A Monday or month boundary may also bisect the simulated downtime.
			v2MihomoAssertPartialGap(t, report, postGap, downtimeStart, downtimeEnd, 0)
			continue
		}
		v2MihomoAssertCounts(t, report, preGap.plus(downtimeEnd.minus(downtimeStart)).plus(postGap))
		// Backdating also moved any earlier gaps into the previous UTC day.
		if want := priorGapBytes + downtimeEnd.minus(downtimeStart).total(); !report.Window.HasGap || report.Totals.GapIncludedBytes != want {
			t.Fatalf("%s did not include continuous downtime bytes exactly once (want %d total gap bytes): %+v", window, want, report)
		}
	}
	v2MihomoAssertNoNegative(t, f, today)
	v2MihomoAssertStopTail(t, f, controller, pinClient, origin.URL, payload, replacementSegment, postGap, downtimeEnd.plus(postGap))
	daemon.stop(t, f)

	reader := v2MihomoOpenPublished(t, f)
	yesterday, err := meter.QueryUsage(t.Context(), reader.DB(), meter.UsageQueryOptions{Now: midnight.Add(-time.Second)})
	us1Must(t, err)
	v2MihomoAssertPartialGap(t, yesterday, preGap, downtimeStart, downtimeEnd, priorGapBytes)
	commitSeq := reader.Meta().CommitSeq
	us1Must(t, reader.Close())
	if commitSeq <= 0 {
		t.Fatalf("final published snapshot has invalid commit_seq %d", commitSeq)
	}
	v2MihomoAssertOfflineReadOnly(t, f, uint64(commitSeq), postGap)
	t.Logf("segments %d -> %d, midnight gap upload=%d download=%d, offline commit_seq=%d",
		segment, replacementSegment, downtimeEnd.up-downtimeStart.up, downtimeEnd.down-downtimeStart.down, commitSeq)
}

type v2MihomoDaemon struct {
	cmd  *exec.Cmd
	log  bytes.Buffer
	done chan struct{}
	err  error
}

func v2MihomoStartDaemon(t *testing.T, f *us1Fixture) *v2MihomoDaemon {
	t.Helper()
	d := &v2MihomoDaemon{cmd: exec.Command(f.cli, "--home", f.home, "daemon", "run"), done: make(chan struct{})}
	d.cmd.Stdout, d.cmd.Stderr = &d.log, &d.log
	d.cmd.WaitDelay = 3 * time.Second
	us1Must(t, d.cmd.Start())
	go func() {
		d.err = d.cmd.Wait()
		close(d.done)
	}()
	t.Cleanup(func() {
		select {
		case <-d.done:
		default:
			_ = d.cmd.Process.Kill()
			<-d.done
			t.Logf("daemon %d cleanup output:\n%s", d.cmd.Process.Pid, &d.log)
		}
	})
	v2MihomoEventually(t, "daemon discovery", func() bool {
		select {
		case <-d.done:
			t.Fatalf("daemon exited before discovery: %v\n%s", d.err, &d.log)
		default:
		}
		info, err := f.discovery()
		return err == nil && info.PID == d.cmd.Process.Pid
	})
	return d
}

func (d *v2MihomoDaemon) stop(t *testing.T, f *us1Fixture) {
	t.Helper()
	f.cliJSON(0, "daemon", "stop")
	<-d.done
	if d.err != nil {
		t.Fatalf("daemon stop: %v\n%s", d.err, &d.log)
	}
}

func (d *v2MihomoDaemon) kill(t *testing.T) {
	t.Helper()
	us1Must(t, d.cmd.Process.Kill())
	<-d.done
	if status, ok := d.cmd.ProcessState.Sys().(syscall.WaitStatus); !ok || status.Signal() != syscall.SIGKILL {
		t.Fatalf("expected daemon SIGKILL, got %v", d.err)
	}
}

func v2MihomoTunnel(t *testing.T, origin string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", http.StatusBadRequest)
			return
		}
		upstream, err := net.DialTimeout("tcp", origin, time.Second)
		if err != nil {
			http.Error(w, "fixture origin unavailable", http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		downstream, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer downstream.Close()
		fmt.Fprint(buffered, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if buffered.Flush() != nil {
			return
		}
		requests.Add(1)
		copied := make(chan struct{})
		go func() {
			_, _ = io.Copy(upstream, buffered)
			_ = upstream.(*net.TCPConn).CloseWrite()
			close(copied)
		}()
		_, _ = io.Copy(downstream, upstream)
		_ = downstream.Close()
		<-copied
	}))
	t.Cleanup(server.Close)
	return server, &requests
}

func v2MihomoPost(t *testing.T, client *http.Client, target, payload string) time.Duration {
	t.Helper()
	elapsed, err := v2MihomoPostResult(client, target, payload)
	us1Must(t, err)
	return elapsed
}

func v2MihomoPostResult(client *http.Client, target, payload string) (time.Duration, error) {
	start := time.Now()
	resp, err := client.Post(target+"/burst", "application/octet-stream", strings.NewReader(payload))
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	elapsed := time.Since(start)
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK || string(body) != payload {
		return 0, fmt.Errorf("burst response %s, %d bytes, want HTTP 200 and the original %d-byte body", resp.Status, len(body), len(payload))
	}
	return elapsed, nil
}

func v2MihomoStream(t *testing.T, f *us1Fixture, controller *core.Client, client *http.Client, target string, chunks chan string, payload, class string, during func(send func())) {
	t.Helper()
	defer close(chunks)
	resp, err := client.Get(target)
	us1Must(t, err)
	defer resp.Body.Close()
	marker := make([]byte, 1)
	_, err = io.ReadFull(resp.Body, marker)
	us1Must(t, err)
	if resp.StatusCode != http.StatusOK || string(marker) != "!" {
		t.Fatalf("%s stream failed to start: %s body %q", class, resp.Status, marker)
	}
	v2MihomoAwaitPublished(t, f, class+" stream checkpoint", func(r *meter.OfflineReader) bool {
		var n int
		us1Must(t, r.DB().QueryRow("SELECT COUNT(*) FROM conn_checkpoints WHERE route_name = 'overseas' AND traffic_class = ?", class).Scan(&n))
		return n == 1
	})

	send := func() {
		t.Helper()
		select {
		case chunks <- payload:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s stream did not accept a payload chunk", class)
		}
		data := make([]byte, len(payload))
		_, err := io.ReadFull(resp.Body, data)
		us1Must(t, err)
		if string(data) != payload {
			t.Fatalf("%s stream returned an unexpected payload", class)
		}
	}
	send()
	if during != nil {
		during(send)
	}
	v2MihomoAssertActiveTransfer(t, f, controller, send, class+" stream")
}

func v2MihomoAssertActiveTransfer(t *testing.T, f *us1Fixture, controller *core.Client, send func(), label string) {
	t.Helper()
	lower := v2MihomoCounts(v2MihomoConnections(t, controller))
	v2MihomoEventually(t, "collector reaches active "+label, func() bool {
		usage := v2MihomoLiveUsage(t, f)
		return usage.Totals.UploadBytes >= lower.up && usage.Totals.DownloadBytes >= lower.down
	})
	send()
	active := v2MihomoCLIUsage(t, f, "summary")
	upper := v2MihomoCounts(v2MihomoConnections(t, controller))
	got := v2MihomoBytes{active.Totals.UploadBytes, active.Totals.DownloadBytes}
	if got.up < lower.up || got.down < lower.down || got.up > upper.up || got.down > upper.down || upper.down <= lower.down {
		t.Fatalf("active %s escaped controller bracket: lower=%+v report=%+v upper=%+v", label, lower, got, upper)
	}
}

type v2MihomoBytes struct{ up, down int64 }

func (b v2MihomoBytes) total() int64 { return b.up + b.down }
func (b v2MihomoBytes) plus(other v2MihomoBytes) v2MihomoBytes {
	return v2MihomoBytes{b.up + other.up, b.down + other.down}
}
func (b v2MihomoBytes) minus(other v2MihomoBytes) v2MihomoBytes {
	return v2MihomoBytes{b.up - other.up, b.down - other.down}
}

func v2MihomoCounts(c core.Connections) v2MihomoBytes {
	return v2MihomoBytes{int64(c.UploadTotal), int64(c.DownloadTotal)}
}

func v2MihomoController(t *testing.T, f *us1Fixture, process *core.CoreRuntimeState) *core.Client {
	t.Helper()
	secret, err := store.ReadCoreSecret(f.state)
	us1Must(t, err)
	client, err := process.NewClient(secret, nil)
	us1Must(t, err)
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func v2MihomoConnections(t *testing.T, controller *core.Client) core.Connections {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	current, err := controller.Connections(ctx)
	us1Must(t, err)
	return current
}

func v2MihomoQuiesced(t *testing.T, controller *core.Client) core.Connections {
	t.Helper()
	var current core.Connections
	v2MihomoEventually(t, "Mihomo connections to close", func() bool {
		current = v2MihomoConnections(t, controller)
		return len(current.Connections) == 0
	})
	return current
}

func v2MihomoEventually(t *testing.T, label string, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if check() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", label)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func v2MihomoCLIUsage(t *testing.T, f *us1Fixture, args ...string) meter.UsageResponse {
	t.Helper()
	var result meter.UsageResponse
	us1Must(t, json.Unmarshal(f.cliJSON(0, append([]string{"usage"}, args...)...).Data, &result))
	return result
}

func v2MihomoLiveUsage(t *testing.T, f *us1Fixture) meter.UsageResponse {
	t.Helper()
	var result meter.UsageResponse
	us1Must(t, json.Unmarshal(f.api(http.MethodGet, "/v1/usage?window=day&by=summary", nil, http.StatusOK).Data, &result))
	return result
}

func v2MihomoAwaitUsage(t *testing.T, f *us1Fixture, want v2MihomoBytes) meter.UsageResponse {
	t.Helper()
	var result meter.UsageResponse
	v2MihomoEventually(t, fmt.Sprintf("usage totals to equal %+v", want), func() bool {
		result = v2MihomoLiveUsage(t, f)
		return result.HasObservations && result.Totals.UploadBytes >= want.up && result.Totals.DownloadBytes >= want.down
	})
	v2MihomoAssertCounts(t, result, want)
	return result
}

func v2MihomoAssertCounts(t *testing.T, usage meter.UsageResponse, want v2MihomoBytes) {
	t.Helper()
	total := usage.Totals
	if total.UploadBytes != want.up || total.DownloadBytes != want.down || total.TotalBytes != want.total() {
		t.Fatalf("%s usage totals %+v, want upload=%d download=%d total=%d", usage.Window.Kind, total, want.up, want.down, want.total())
	}
}

func v2MihomoAssertRoutes(t *testing.T, usage meter.UsageResponse, payload int64) {
	t.Helper()
	want := map[string]string{"direct": "overseas", "proxied": "overseas", "unattributed": "unknown"}
	got := make(map[string]int64)
	for _, item := range usage.Items {
		if item.TotalBytes == nil {
			continue
		}
		class, status := item.TrafficClass, "measured"
		if item.Key == "unknown" && class == "unknown" {
			// The route view projects missing attribution as unknown while
			// retaining the measured bytes in the unattributed summary.
			class, status = "unattributed", "unknown"
		}
		if item.UploadBytes == nil || item.DownloadBytes == nil || *item.TotalBytes != *item.UploadBytes+*item.DownloadBytes ||
			item.TelemetryStatus != status || item.Key == "domestic" {
			t.Fatalf("invalid measured route item: %+v", item)
		}
		switch class {
		case "direct":
			if item.Key != "overseas" {
				t.Fatalf("DIRECT traffic assigned to %q", item.Key)
			}
		case "proxied":
			if item.Key != "overseas" && item.Key != "pin-us" {
				t.Fatalf("proxied traffic assigned to %q", item.Key)
			}
		case "unattributed":
		default:
			t.Fatalf("unexpected route traffic class %q", class)
		}
		got[class] += *item.TotalBytes
		if want[class] == item.Key && *item.DownloadBytes >= payload {
			delete(want, class)
		}
	}
	total := usage.Totals
	if len(want) != 0 || got["direct"] != total.DirectBytes || got["proxied"] != total.ProxiedBytes ||
		got["unattributed"] != total.UnattributedBytes || total.DirectBytes+total.ProxiedBytes+total.UnattributedBytes != total.TotalBytes {
		t.Fatalf("incorrect class attribution by route: missing=%v reported=%v totals=%+v items=%+v", want, got, total, usage.Items)
	}
}

func v2MihomoAssertBreakdowns(t *testing.T, f *us1Fixture, want v2MihomoBytes, payload int64) {
	t.Helper()
	v2MihomoAwaitPublished(t, f, "settled usage breakdowns", func(reader *meter.OfflineReader) bool {
		report, err := meter.QueryUsage(t.Context(), reader.DB(), meter.UsageQueryOptions{})
		us1Must(t, err)
		return report.Totals.UploadBytes == want.up && report.Totals.DownloadBytes == want.down
	})
	for _, dim := range []string{"route", "sub", "process", "domain", "node"} {
		live := v2MihomoCLIUsage(t, f, "by-"+dim, "--compare")
		offline := v2MihomoCLIUsage(t, f, "by-"+dim, "--compare", "--offline")
		by := dim
		if dim == "sub" {
			by = "subscription"
		}
		v2MihomoAssertCounts(t, live, want)
		v2MihomoAssertCounts(t, offline, want)
		if live.Source != "live_daemon" || offline.Source != "offline_snapshot" ||
			live.CommitSeq == nil || offline.CommitSeq == nil || live.By != by || offline.By != by ||
			!reflect.DeepEqual(live.Totals, offline.Totals) || !reflect.DeepEqual(live.Items, offline.Items) ||
			live.Comparison == nil || !reflect.DeepEqual(live.Comparison, offline.Comparison) {
			t.Fatalf("by-%s live and published reports differ: live=%+v offline=%+v", dim, live, offline)
		}
		cmp := live.Comparison
		if cmp.CurrentCompleted.Coverage != "incomplete" || cmp.PreviousCompleted.Coverage != "incomplete" ||
			cmp.CurrentCompleted.TotalBytes != 0 || cmp.PreviousCompleted.TotalBytes != 0 || cmp.DeltaBytes != 0 ||
			cmp.DeltaPct != nil || cmp.CurrentCompleted.StartAt == "" || cmp.PreviousCompleted.EndAt == "" {
			t.Fatalf("by-%s invalid completed-period comparison: %+v", dim, cmp)
		}
		var totals v2MihomoBytes
		var unknownDown int64
		for _, item := range live.Items {
			if item.UploadBytes == nil || item.DownloadBytes == nil || item.TotalBytes == nil {
				if dim != "route" || item.TelemetryStatus != "unknown" || item.Reason != "external_route" {
					t.Fatalf("by-%s unmeasured row: %+v", dim, item)
				}
				continue
			}
			totals.up += *item.UploadBytes
			totals.down += *item.DownloadBytes
			if item.Key == "unknown" {
				if item.TelemetryStatus != "unknown" {
					t.Fatalf("by-%s missing attribution claims %q", dim, item.TelemetryStatus)
				}
				unknownDown += *item.DownloadBytes
			}
		}
		if totals != want || unknownDown < payload {
			t.Fatalf("by-%s directional totals %+v and unknown download %d, want %+v and >=%d", dim, totals, unknownDown, want, payload)
		}
		expectedKey := map[string]string{"sub": "metering", "node": "metering::local", "domain": "localhost"}[dim]
		if expectedKey != "" {
			for _, report := range []meter.UsageResponse{live, offline} {
				hasAttributableBytes := slices.ContainsFunc(report.Items, func(item meter.UsageItem) bool {
					return item.Key == expectedKey && item.TotalBytes != nil && *item.TotalBytes > 0
				})
				if !hasAttributableBytes {
					t.Fatalf("by-%s %s report has no positive attributable bytes for %q", dim, report.Source, expectedKey)
				}
			}
		}
		if dim == "domain" {
			for _, item := range live.Items {
				if item.Key == "127.0.0.1" {
					t.Fatal("by-domain used the missing host's destination IP")
				}
			}
		}
	}
}

func v2MihomoAssertStopTail(t *testing.T, f *us1Fixture, controller *core.Client, client *http.Client, target, payload string,
	segment int64, measured, sampled v2MihomoBytes) {
	t.Helper()
	// Pause accounting while forwarding the final request so there is
	// deterministically traffic after the last committed sample.
	disabled := false
	f.cfg.Metering.Enabled = &disabled
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	tailStart := time.Now().UTC()
	v2MihomoPost(t, client, target, payload)
	tailEnd := time.Now().UTC()
	forwarded := v2MihomoCounts(v2MihomoQuiesced(t, controller)).minus(sampled)
	if forwarded.up < int64(len(payload)) || forwarded.down < int64(len(payload)) {
		t.Fatalf("stop tail did not contain the forwarded payload: %+v", forwarded)
	}
	f.cliJSON(0, "core", "stop")
	stoppedAt := time.Now().UTC()
	f.cfg.Metering.Enabled = nil
	us1Must(t, store.WriteConfig(f.input, f.cfg))
	f.cliJSON(0, "core", "start")
	if next := v2MihomoSegment(t, f, f.record().PID); next == segment {
		t.Fatal("core start reused the explicitly stopped metering segment")
	}
	usage := v2MihomoAwaitUsage(t, f, measured)
	gap := v2MihomoFindGap(t, usage, "core_replaced_tail")
	if !usage.Totals.UnseenTailUnknown || gap.GapUploadBytes != nil || gap.GapDownloadBytes != nil ||
		gap.ContinuousUpload || gap.ContinuousDownload {
		t.Fatalf("explicit stop did not disclose the unknown tail: %+v (%+v)", gap, usage.Totals)
	}
	db := us4V2Telemetry(t, f)
	var lastSample, gapStart, gapEnd, reason string
	var unseen bool
	us1Must(t, db.QueryRow(`SELECT s.last_sample_at, g.start_at, g.end_at, s.end_reason, s.unseen_tail_unknown
		FROM metering_segments s JOIN telemetry_gaps g USING (segment_id)
		WHERE s.segment_id = ? AND g.gap_id = ?`, segment, gap.GapID).Scan(&lastSample, &gapStart, &gapEnd, &reason, &unseen))
	if reason != "core_stopped" || !unseen || lastSample != gapStart || gapStart >= meter.FormatTimestamp(tailStart) ||
		gapEnd < meter.FormatTimestamp(tailEnd) || gapEnd > meter.FormatTimestamp(stoppedAt) {
		t.Fatalf("incorrect explicit stop interval: reason=%q unseen=%v sample=%s gap=%s..%s", reason, unseen, lastSample, gapStart, gapEnd)
	}
}

func v2MihomoAssertExternal(t *testing.T, data json.RawMessage) {
	t.Helper()
	var report struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	us1Must(t, json.Unmarshal(data, &report))
	var count int
	for _, item := range report.Items {
		if string(item["key"]) != `"domestic"` {
			continue
		}
		count++
		for key, want := range map[string]string{
			"traffic_class": `"unknown"`, "telemetry_status": `"unknown"`, "reason": `"external_route"`,
			"upload_bytes": "null", "download_bytes": "null", "total_bytes": "null",
		} {
			if string(item[key]) != want {
				t.Fatalf("external route %s = %s, want %s", key, item[key], want)
			}
		}
	}
	if count != 1 {
		t.Fatalf("expected one projected external route, got %d: %s", count, data)
	}
}

func v2MihomoOpenPublished(t *testing.T, f *us1Fixture) *meter.OfflineReader {
	t.Helper()
	reader, state, err := meter.OpenOfflineSnapshot(t.Context(), f.paths)
	us1Must(t, err)
	if state != meter.OfflineStateReady {
		t.Fatalf("published telemetry snapshot unavailable: state %v", state)
	}
	return reader
}

func v2MihomoAwaitPublished(t *testing.T, f *us1Fixture, label string, check func(*meter.OfflineReader) bool) {
	t.Helper()
	v2MihomoEventually(t, label, func() bool {
		reader := v2MihomoOpenPublished(t, f)
		defer reader.Close()
		return check(reader)
	})
}

func v2MihomoSegment(t *testing.T, f *us1Fixture, pid int) int64 {
	t.Helper()
	var id int64
	v2MihomoAwaitPublished(t, f, fmt.Sprintf("active segment for core %d", pid), func(r *meter.OfflineReader) bool {
		err := r.DB().QueryRow("SELECT segment_id FROM metering_segments WHERE end_reason = '' AND pid = ?", pid).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return false
		}
		us1Must(t, err)
		return true
	})
	return id
}

func v2MihomoAssertNoNegative(t *testing.T, f *us1Fixture, usage meter.UsageResponse) {
	t.Helper()
	if usage.CommitSeq == nil {
		t.Fatal("metered usage is missing commit_seq")
	}
	v2MihomoAwaitPublished(t, f, "snapshot containing latest measured traffic", func(reader *meter.OfflineReader) bool {
		if reader.Meta().CommitSeq < int64(*usage.CommitSeq) {
			return false
		}
		var invalid int
		us1Must(t, reader.DB().QueryRow(`
			SELECT (SELECT COUNT(*) FROM metering_segments WHERE last_upload_total < 0 OR last_download_total < 0 OR upload_continuous = 0 OR download_continuous = 0)
			     + (SELECT COUNT(*) FROM usage_daily WHERE upload_bytes < 0 OR download_bytes < 0)
			     + (SELECT COUNT(*) FROM usage_hourly WHERE upload_bytes < 0 OR download_bytes < 0)
			     + (SELECT COUNT(*) FROM meter_ticks WHERE proxied_upload < 0 OR proxied_download < 0 OR core_unattributed_upload < 0 OR core_unattributed_download < 0)
			     + (SELECT COUNT(*) FROM telemetry_gaps WHERE reason = 'counter_regressed' OR gap_upload_bytes < 0 OR gap_download_bytes < 0)
		`).Scan(&invalid))
		if invalid != 0 {
			t.Fatalf("found %d negative or regressed telemetry records", invalid)
		}
		return true
	})
}

func v2MihomoBackdateCheckpoint(t *testing.T, f *us1Fixture, segment int64, midnight time.Time) {
	t.Helper()
	// The daemon is stopped. Move its final checkpoint and measured day to the
	// previous UTC day while preserving the live core identity and counters.
	// The new daemon will close the gap with a real /connections sample.
	path := url.URL{Scheme: "file", Path: filepath.Join(f.paths.StateDir, meter.TelemetryDBFile)}
	db, err := sql.Open("sqlite", path.String()+"?mode=rw")
	us1Must(t, err)
	defer db.Close()
	tx, err := db.BeginTx(t.Context(), nil)
	us1Must(t, err)
	defer tx.Rollback()
	before := midnight.Add(-time.Second)
	stamp := meter.FormatTimestamp(before)
	result, err := tx.Exec("UPDATE metering_segments SET last_sample_at = ? WHERE segment_id = ? AND end_reason = ''", stamp, segment)
	us1Must(t, err)
	changed, err := result.RowsAffected()
	us1Must(t, err)
	if changed != 1 {
		t.Fatalf("expected to backdate one active segment, updated %d", changed)
	}
	_, err = tx.Exec("UPDATE snapshot_meta SET metering_started_at = ?, metering_last_observed_at = ?", stamp, stamp)
	us1Must(t, err)
	_, err = tx.Exec("UPDATE usage_daily SET utc_day = ? WHERE utc_day = ?", meter.FormatUTCDay(before), meter.FormatUTCDay(midnight))
	us1Must(t, err)
	// Also shift any pre-midnight gaps (e.g., crash-replay or hot-reload WS reconnect gaps)
	// to the previous UTC day so today starts cleanly at 0 bytes before midnight downtime resumes.
	prevGapStart := meter.FormatTimestamp(before.Add(-2 * time.Second))
	_, err = tx.Exec("UPDATE telemetry_gaps SET start_at = ?, end_at = ? WHERE end_at >= ?", prevGapStart, stamp, meter.FormatTimestamp(midnight))
	us1Must(t, err)
	us1Must(t, tx.Commit())
}

func v2MihomoFindGap(t *testing.T, usage meter.UsageResponse, reason string) meter.UsageGap {
	t.Helper()
	var match *meter.UsageGap
	for _, g := range usage.OverlappingGaps {
		if g.Reason == reason {
			if match != nil && reason != "daemon_downtime" {
				t.Fatalf("duplicated %s gap: %+v", reason, usage.OverlappingGaps)
			}
			// The latest daemon_downtime is the midnight gap. Earlier gaps
			// can be present in the same window after crash replay.
			if match == nil || g.GapID > match.GapID {
				match = &g
			}
		}
	}
	if match == nil {
		t.Fatalf("missing %s gap in %+v", reason, usage.OverlappingGaps)
	}
	return *match
}

func v2MihomoAssertPartialGap(t *testing.T, report meter.UsageResponse, measured, start, end v2MihomoBytes, priorGapBytes int64) meter.UsageGap {
	t.Helper()
	v2MihomoAssertCounts(t, report, measured)
	gap := v2MihomoFindGap(t, report, "daemon_downtime")
	if !report.Window.HasGap || report.Window.Coverage != "incomplete" || report.Totals.GapIncludedBytes != priorGapBytes ||
		!gap.ContinuousUpload || !gap.ContinuousDownload {
		t.Fatalf("split window prorated or hid a continuous gap: %+v", report)
	}
	delta := end.minus(start)
	for _, field := range []struct {
		name string
		got  *int64
		want int64
	}{
		{"start upload", gap.StartUploadTotal, start.up}, {"end upload", gap.EndUploadTotal, end.up}, {"upload bytes", gap.GapUploadBytes, delta.up},
		{"start download", gap.StartDownloadTotal, start.down}, {"end download", gap.EndDownloadTotal, end.down}, {"download bytes", gap.GapDownloadBytes, delta.down},
	} {
		if field.got == nil || *field.got != field.want {
			t.Fatalf("gap %s = %v, want %d: %+v", field.name, field.got, field.want, gap)
		}
	}
	return gap
}

func v2MihomoAssertOfflineReadOnly(t *testing.T, f *us1Fixture, commitSeq uint64, want v2MihomoBytes) {
	t.Helper()
	us1Must(t, os.Chmod(f.paths.StateDir, 0500))
	defer func() { us1Must(t, os.Chmod(f.paths.StateDir, 0700)) }()
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	us1Must(t, err)
	defer unix.Close(fd)
	const writes = unix.IN_MODIFY | unix.IN_ATTRIB | unix.IN_CLOSE_WRITE | unix.IN_CREATE | unix.IN_DELETE |
		unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF
	us1Must(t, filepath.WalkDir(f.home, func(path string, entry os.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			_, err = unix.InotifyAddWatch(fd, path, writes)
		}
		return err
	}))
	raw := f.cliJSON(0, "usage", "by-route", "--offline").Data
	var report meter.UsageResponse
	us1Must(t, json.Unmarshal(raw, &report))
	if report.CommitSeq == nil || *report.CommitSeq != commitSeq || report.DaemonState != "unknown" || report.Source != "offline_snapshot" {
		t.Fatalf("offline CLI metadata does not match published commit_seq %d: %s", commitSeq, raw)
	}
	v2MihomoAssertExternal(t, raw)
	v2MihomoAssertCounts(t, report, want)
	var events [4096]byte
	n, err := unix.Read(fd, events[:])
	if !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("offline CLI filesystem mutation watch: read %d bytes, err=%v, events=%x", n, err, events[:max(n, 0)])
	}
}
