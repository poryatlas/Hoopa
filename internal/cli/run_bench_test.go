package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func canonicalTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func testTrueBinary(t *testing.T) string {
	t.Helper()
	if path, err := exec.LookPath("true"); err == nil {
		return path
	}
	for _, candidate := range []string{"/usr/bin/true", "/bin/true"} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	t.Fatal("resolve true binary: not found in PATH or standard locations")
	return ""
}

func TestRunStartupLatencySC005(t *testing.T) {
	thresholdEnforced := true
	switch value := os.Getenv("HOOPA_ENFORCE_LATENCY"); value {
	case "1", "":
	case "0":
		thresholdEnforced = false
	default:
		t.Fatalf("invalid HOOPA_ENFORCE_LATENCY %q, want 0 or 1", value)
	}

	binary := os.Getenv("HOOPA_BIN")
	if binary == "" {
		binary = filepath.Join(t.TempDir(), "hoopa")
		build := exec.CommandContext(t.Context(), "go", "build", "-mod=vendor", "-o", binary, "./cmd/hoopa")
		build.Dir = filepath.Join("..", "..")
		build.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "CGO_ENABLED=0")
		if output, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build hoopa: %v\n%s", err, output)
		}
	}

	home := t.TempDir()
	add := exec.CommandContext(t.Context(), binary, "--home", home, "route", "add", "domestic",
		"--type", "external", "--url", "http://127.0.0.1:28080")
	if output, err := add.CombinedOutput(); err != nil {
		t.Fatalf("add external route: %v\n%s", err, output)
	}

	run := func(program string, args ...string) time.Duration {
		cmd := exec.CommandContext(t.Context(), program, args...)
		start := time.Now()
		err := cmd.Run()
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("run %s: %v", cmd, err)
		}
		return elapsed
	}
	trueBin := testTrueBinary(t)
	wrappedArgs := []string{"--home", home, "run", "domestic", "--", trueBin}
	for range 5 {
		run(trueBin)
		run(binary, wrappedArgs...)
	}

	const samples = 100
	var baseline, hoopa, paired [samples]time.Duration
	for i := range samples {
		baseline[i] = run(trueBin)
		hoopa[i] = run(binary, wrappedArgs...)
		paired[i] = hoopa[i] - baseline[i]
	}
	slices.Sort(baseline[:])
	slices.Sort(hoopa[:])
	slices.Sort(paired[:])
	median := func(values []time.Duration) time.Duration {
		return (values[samples/2-1] + values[samples/2]) / 2
	}
	const p95Index = (95*samples+99)/100 - 1 // Nearest-rank percentile, zero-based.
	baselineP50, hoopaP50 := median(baseline[:]), median(hoopa[:])
	pairedP50, pairedP95 := median(paired[:]), paired[p95Index]
	t.Logf("GOOS=%s GOARCH=%s cpu=%q samples=%d baseline_p50=%v hoopa_p50=%v p50=%v p95=%v threshold_enforced=%t",
		runtime.GOOS, runtime.GOARCH, startupLatencyCPU(), samples, baselineP50, hoopaP50, pairedP50, pairedP95, thresholdEnforced)
	if thresholdEnforced && pairedP50 > 15*time.Millisecond {
		t.Fatalf("hoopa run paired p50 startup overhead %v exceeds 15ms", pairedP50)
	}
}

func startupLatencyCPU() string {
	if info, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(info), "\n") {
			key, value, found := strings.Cut(line, ":")
			if found && strings.TrimSpace(key) == "model name" {
				return strings.TrimSpace(value)
			}
		}
	}
	return strconv.Itoa(runtime.NumCPU()) + " logical CPUs"
}

// Measure the shipped binary, not a race-instrumented test helper. Interleave
// each invocation with the same direct exec to account for host scheduling.
func TestV3StartupProfiles(t *testing.T) {
	thresholdEnforced := true
	switch value := os.Getenv("HOOPA_ENFORCE_LATENCY"); value {
	case "1", "":
	case "0":
		thresholdEnforced = false
	default:
		t.Fatalf("invalid HOOPA_ENFORCE_LATENCY %q, want 0 or 1", value)
	}
	binary := us3BuildHoopa(t)
	home := t.TempDir()
	if out, err := exec.CommandContext(t.Context(), binary, "--home", home, "route", "add", "local", "--type", "external", "--url", "http://127.0.0.1:28080").CombinedOutput(); err != nil {
		t.Fatalf("setup: %v %s", err, out)
	}
	v3WriteCustomProfiles(t, filepath.Join(home, "config"))
	trueBin := testTrueBinary(t)
	for _, target := range []string{"generic", "node", "custom-env", "custom-node", "resolve"} {
		t.Run(target, func(t *testing.T) {
			args := []string{"--home", home, "run", "local", "--target", target, "--", trueBin}
			if target == "resolve" {
				args = []string{"--home", home, "env", "resolve", "local"}
			}
			elapsed := func(exe string, args ...string) time.Duration {
				cmd := exec.CommandContext(t.Context(), exe, args...)
				start := time.Now()
				if err := cmd.Run(); err != nil {
					t.Fatalf("%s %v: %v", exe, args, err)
				}
				return time.Since(start)
			}
			const samples = 100
			paired := make([]time.Duration, 0, samples)
			for i := -5; i < samples; i++ {
				baseline := elapsed(trueBin)
				d := elapsed(binary, args...) - baseline
				if i >= 0 {
					paired = append(paired, d)
				}
			}
			slices.Sort(paired)
			median := (paired[49] + paired[50]) / 2
			t.Logf("target=%s GOOS=%s GOARCH=%s cpu=%q samples=%d p50=%v p95=%v threshold_enforced=%t", target, runtime.GOOS, runtime.GOARCH, startupLatencyCPU(), samples, median, paired[94], thresholdEnforced)
			if thresholdEnforced && median >= 15*time.Millisecond {
				t.Errorf("paired median %v must be below 15 ms", median)
			}
		})
	}
}
