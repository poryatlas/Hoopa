package doctor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/poryatlas/hoopa/internal/envfmt"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"golang.org/x/sys/unix"
)

type trialPort interface {
	Endpoint() netip.AddrPort
	Refused(context.Context) bool
	Close() error
}

// RunSelfCheck is a bounded negative control for one trusted adapter. It
// cannot establish which path a successful application request followed.
func RunSelfCheck(ctx context.Context, b Binding, profile envfmt.Profile, argv, baseEnv []string, guard func(context.Context) bool) (SelfCheck, error) {
	return runSelfCheck(ctx, b, profile, argv, baseEnv, guard, func() (trialPort, error) { return platform.ReserveTrialPort() })
}

func runSelfCheck(ctx context.Context, b Binding, profile envfmt.Profile, argv, baseEnv []string, guard func(context.Context) bool, reserve func() (trialPort, error)) (SelfCheck, error) {
	s := SelfCheck{Baseline: "not_run", Trial: "not_run"}
	unknown := func(reason string) (SelfCheck, error) {
		if ctx.Err() == context.Canceled {
			return s, ctx.Err()
		}
		if ctx.Err() == context.DeadlineExceeded {
			reason = "timeout"
		}
		s.Check = Result("unknown", reason, "Check the trusted adapter and retry in an isolated session.")
		return s, nil
	}
	if ctx.Err() != nil {
		return unknown("timeout")
	}
	if !guard(ctx) {
		return unknown("publication_changed")
	}
	if len(argv) == 0 {
		return s, fs.ErrNotExist
	}
	adapter, err := resolveAdapter(argv[0])
	if err != nil {
		return s, err
	}
	defer adapter.file.Close()
	execTrial := func(r route.ResolvedRoute, challenge string) (platform.TrialResult, error) {
		env := envfmt.ProfileEnvironment(baseEnv, r, profile)
		filtered := env[:0]
		for _, item := range env {
			if !strings.HasPrefix(item, "HOOPA_DOCTOR_CHALLENGE=") {
				filtered = append(filtered, item)
			}
		}
		env = append(filtered, "HOOPA_DOCTOR_CHALLENGE="+challenge)
		return platform.RunTrial(ctx, platform.Trial{Argv: argv, Path: adapter.path, Env: env, OutputLimit: 1024}, nil)
	}

	first := challengeToken()
	if !adapter.valid() {
		return unknown("adapter_changed")
	}
	baseline, err := execTrial(b.Resolved, first)
	if baseline.Started {
		s.Baseline = "inconclusive"
	}
	if baseline.TimedOut || ctx.Err() != nil {
		return unknown("timeout")
	}
	if err != nil {
		return s, err
	}
	if baseline.Overflow {
		return unknown("invalid_result")
	}
	if !baseline.Success {
		return unknown("baseline_failed")
	}
	if adapterResult(baseline.Output, first, netip.AddrPort{}) != "reply" {
		return unknown("invalid_result")
	}
	s.Baseline = "reply"

	proxy, err := url.Parse(b.Resolved.ProxyURL)
	if err != nil {
		return unknown("port_unverified")
	}
	port, err := reserve()
	if err != nil {
		return unknown("port_unverified")
	}
	defer port.Close()
	endpoint := port.Endpoint()
	if original, err := netip.ParseAddrPort(proxy.Host); err == nil && original.Addr().Unmap() == endpoint.Addr() && original.Port() == endpoint.Port() {
		return unknown("port_unverified")
	}
	proxy.Host = endpoint.String()
	trialRoute := b.Resolved
	trialRoute.ProxyURL = proxy.String()
	second := challengeToken()
	for second == first {
		second = challengeToken()
	}
	before := guard(ctx)
	if !port.Refused(ctx) {
		return unknown("port_unverified")
	}
	if !adapter.valid() {
		return unknown("adapter_changed")
	}
	if !before {
		return unknown("publication_changed")
	}

	trial, err := execTrial(trialRoute, second)
	if trial.Started {
		s.Trial = "inconclusive"
	}
	if trial.TimedOut || ctx.Err() != nil {
		return unknown("timeout")
	}
	if err != nil {
		if !adapter.valid() {
			return unknown("adapter_changed")
		}
		return s, err
	}
	if !port.Refused(ctx) {
		return unknown("port_unverified")
	}
	current := guard(ctx)
	if !adapter.valid() {
		return unknown("adapter_changed")
	}
	if ctx.Err() != nil {
		return unknown("timeout")
	}
	if !trial.Success {
		return unknown("invalid_result")
	}
	switch adapterResult(trial.Output, second, endpoint) {
	case "reply":
		// A fresh reply through an invalid endpoint is independent of a
		// concurrent change to the original publication.
		s.Trial = "reply"
		s.Check = Result("fail", "bypass_detected", "Check NO_PROXY bypass rules, ambient overrides and possible resident reuse. Retry in isolation.")
	case "proxy_refused":
		if !current {
			return unknown("publication_changed")
		}
		s.Trial = "proxy_refused"
		s.Check = Result("pass", "proxy_refused", "")
	default:
		return unknown("invalid_result")
	}
	return s, nil
}

func challengeToken() string {
	var data [16]byte
	rand.Read(data[:])
	return hex.EncodeToString(data[:])
}

// Explicit key counts reject optional-looking nulls and mixed reply shapes.
func adapterResult(data []byte, challenge string, endpoint netip.AddrPort) string {
	var fields map[string]json.RawMessage
	if DecodeObject(data, &fields, true) != nil || fields["challenge"] == nil || fields["result"] == nil {
		return ""
	}
	var record struct {
		Challenge string `json:"challenge"`
		Result    string `json:"result"`
		Host      string `json:"host"`
		Port      uint16 `json:"port"`
		Error     string `json:"error"`
	}
	if json.Unmarshal(data, &record) != nil || record.Challenge != challenge {
		return ""
	}
	switch record.Result {
	case "reply":
		if len(fields) == 2 {
			return record.Result
		}
	case "proxy_refused":
		if endpoint.IsValid() && len(fields) == 5 && fields["host"] != nil && fields["port"] != nil && fields["error"] != nil &&
			record.Host == endpoint.Addr().String() && record.Port == endpoint.Port() && record.Error == "ECONNREFUSED" {
			return record.Result
		}
	}
	return ""
}

// Hold the original inode to prevent reuse. Compare ctime as well so an
// in-place replacement cannot qualify as the same operation.
type trialAdapter struct {
	path string
	file *os.File
	info fs.FileInfo
}

func resolveAdapter(command string) (trialAdapter, error) {
	path, err := exec.LookPath(command)
	if errors.Is(err, exec.ErrNotFound) {
		return trialAdapter{}, fs.ErrNotExist
	}
	if err != nil {
		return trialAdapter{}, err
	}
	// Preserve kernel path traversal across symlinks and "..". Both starts
	// inherit the same working directory from the invoking process.
	fd, err := unix.Open(path, platform.PathOpenFlag|unix.O_CLOEXEC, 0)
	if err != nil {
		return trialAdapter{}, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		return trialAdapter{}, fs.ErrPermission
	}
	return trialAdapter{path, file, info}, nil
}
func (a trialAdapter) valid() bool {
	info, err := os.Stat(a.path)
	return err == nil && os.SameFile(info, a.info) && platform.ChangeTime(info.Sys().(*syscall.Stat_t)) == platform.ChangeTime(a.info.Sys().(*syscall.Stat_t))
}
