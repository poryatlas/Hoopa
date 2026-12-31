package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

func boolPtr(v bool) *bool { return &v }
func intPtr(v int) *int    { return &v }

func TestV2UnitStoreSubRetireLock(t *testing.T) {
	paths, err := ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	acquire := func(exclusive bool) *ConfigLock {
		t.Helper()
		lock, err := paths.LockSubRetireContext(ctx, exclusive)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = lock.Close() })
		return lock
	}
	assertBlocked := func(exclusive bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		lock, err := paths.LockSubRetireContext(ctx, exclusive)
		if lock != nil {
			_ = lock.Close()
		}
		if lock != nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("contended lock (exclusive=%t) = %v, %v, want deadline exceeded", exclusive, lock, err)
		}
	}

	first, second := acquire(false), acquire(false)
	info, err := first.file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode() != PrivateFileMode || filepath.Base(first.file.Name()) != subRetireLockFile {
		t.Fatalf("retirement lock file = %s, mode %s, want %s with mode 0600", first.file.Name(), info.Mode(), subRetireLockFile)
	}
	for _, fd := range []uintptr{first.file.Fd(), uintptr(first.Root().FD())} {
		flags, err := unix.FcntlInt(fd, unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Fatalf("F_GETFD for retirement lock descriptor %d = %#x, %v, want FD_CLOEXEC", fd, flags, err)
		}
	}
	assertBlocked(true)
	if err := errors.Join(first.Close(), second.Close()); err != nil {
		t.Fatal(err)
	}

	acquire(true)
	assertBlocked(false)
	assertBlocked(true)
}

func TestV2UnitStorePendingStopEvent(t *testing.T) {
	state, err := OpenRoot(filepath.Join(canonicalTempDir(t), "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	event := PendingStopEvent{
		TxID: "0123456789abcdef", BootID: "fixture-boot", PID: 123,
		Starttime: 456, StoppedAt: "2026-12-02T12:00:00.123456789+08:00",
	}
	if err := WritePendingStopEvent(state, event); err != nil {
		t.Fatal(err)
	}
	if err := WritePendingPubEvent(state, PendingPubEvent{TxID: event.TxID}); err != nil {
		t.Fatal(err)
	}
	name := PendingEventsDir + "/stop-" + event.TxID + ".json"
	info, err := os.Lstat(filepath.Join(state.Path(), name))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode() != PrivateFileMode {
		t.Fatalf("stop handoff mode = %s, want regular 0600 file", info.Mode())
	}
	want := event
	want.SchemaVersion, want.StoppedAt = SchemaVersion, "2026-12-02T04:00:00.123456789Z"
	var onDisk PendingStopEvent
	if err := state.ReadJSON(name, &onDisk); err != nil {
		t.Fatal(err)
	}
	if onDisk != want {
		t.Fatalf("written event = %+v, want %+v", onDisk, want)
	}
	events, err := ListPendingStopEvents(state)
	if err != nil || len(events) != 1 || events[0] != want {
		t.Fatalf("listed events = %+v, %v, want only %+v", events, err, want)
	}
	for range 2 {
		if err := RemovePendingStopEvent(state, event.TxID); err != nil {
			t.Fatal(err)
		}
	}
	events, err = ListPendingStopEvents(state)
	if err != nil || len(events) != 0 {
		t.Fatalf("listed events after removal = %+v, %v, want none", events, err)
	}
}

func TestV2UnitStorePendingStopEventRetriesParentSync(t *testing.T) {
	state, err := OpenRoot(filepath.Join(canonicalTempDir(t), "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	event := PendingStopEvent{
		TxID: "0123456789abcdef", BootID: "fixture-boot", PID: 123,
		Starttime: 456, StoppedAt: "2026-12-02T04:00:00Z",
	}
	var stateStat unix.Stat_t
	if err := unix.Fstat(state.fd(), &stateStat); err != nil {
		t.Fatal(err)
	}
	parentSyncs := 0
	state.syncDir = func(fd int) error {
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			return err
		}
		if stat.Dev == stateStat.Dev && stat.Ino == stateStat.Ino {
			parentSyncs++
			if parentSyncs == 1 {
				return unix.EIO
			}
		}
		return unix.Fsync(fd)
	}
	if err := WritePendingStopEvent(state, event); !errors.Is(err, unix.EIO) {
		t.Fatalf("first write error = %v, want EIO syncing the state directory", err)
	}
	if err := WritePendingStopEvent(state, event); err != nil || parentSyncs != 2 {
		t.Fatalf("retry error = %v, parent sync attempts = %d, want success after two attempts", err, parentSyncs)
	}
}

func TestV2UnitStoreConfigValidationMatrix(t *testing.T) {
	// 1. DefaultConfig omits additive metering/health blocks so v0.1 YAML stays byte-identical.
	def := DefaultConfig()
	if def.Metering != nil || def.Health != nil {
		t.Fatalf("DefaultConfig must leave Metering/Health nil, got %+v / %+v", def.Metering, def.Health)
	}
	rawDef, err := yaml.Marshal(def)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawDef, []byte("metering:")) || bytes.Contains(rawDef, []byte("health:")) {
		t.Fatalf("DefaultConfig YAML leaked v0.2 blocks:\n%s", rawDef)
	}
	if err := def.Validate(); err != nil {
		t.Fatalf("DefaultConfig invalid: %v", err)
	}

	effM := def.EffectiveMetering()
	if !effM.Enabled || effM.SampleIntervalMS != 1000 || effM.PublishIntervalSec != 5 ||
		effM.RetentionHourlyDays != 7 || effM.RetentionDailyDays != 93 ||
		effM.RetentionEventsDays != 90 || effM.MaxCardinalityPerDay != 1000 {
		t.Fatalf("unexpected EffectiveMetering defaults: %+v", effM)
	}
	effH := def.EffectiveHealth()
	if effH.Refresh.Enabled || effH.Refresh.IntervalSec != 3600 ||
		effH.Refresh.QuotaWarningPct != 80 || effH.Refresh.QuotaCriticalPct != 95 ||
		effH.Refresh.ExpiryWarningDays != 7 || effH.Refresh.ExpiryCriticalDays != 2 {
		t.Fatalf("unexpected EffectiveHealth.Refresh defaults: %+v", effH.Refresh)
	}
	if effH.Outage.Enabled || effH.Outage.AllowLoopbackTargets ||
		effH.Outage.IntervalSec != 300 || effH.Outage.ReprobeIntervalSec != 30 ||
		effH.Outage.MinConsecutiveRounds != 2 || effH.Outage.ConfirmationWindowSec != 180 ||
		effH.Outage.TimeoutMS != 5000 {
		t.Fatalf("unexpected EffectiveHealth.Outage defaults: %+v", effH.Outage)
	}

	// 2. Table-driven validation matrix.
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr bool
	}{
		{
			name: "valid_strict_confirmation_window_61",
			mutate: func(c *Config) {
				c.Health = &HealthConfig{
					Outage: &HealthOutageConfig{
						Enabled:               boolPtr(true),
						ReprobeIntervalSec:    intPtr(30),
						MinConsecutiveRounds:  intPtr(3),
						ConfirmationWindowSec: intPtr(61),
						Targets:               []string{"https://a.example/204", "https://b.example/204"},
					},
				}
			},
			wantErr: false,
		},
		{
			name: "reject_confirmation_window_equality_30x2_eq_60",
			mutate: func(c *Config) {
				c.Health = &HealthConfig{
					Outage: &HealthOutageConfig{
						Enabled:               boolPtr(false),
						ReprobeIntervalSec:    intPtr(30),
						MinConsecutiveRounds:  intPtr(3),
						ConfirmationWindowSec: intPtr(60),
					},
				}
			},
			wantErr: true,
		},
		{
			name: "reject_confirmation_window_less_than_reprobe_span",
			mutate: func(c *Config) {
				c.Health = &HealthConfig{
					Outage: &HealthOutageConfig{
						ReprobeIntervalSec:    intPtr(40),
						MinConsecutiveRounds:  intPtr(3),
						ConfirmationWindowSec: intPtr(70),
					},
				}
			},
			wantErr: true,
		},
		{
			name: "reject_loopback_targets_by_default",
			mutate: func(c *Config) {
				c.Health = &HealthConfig{
					Outage: &HealthOutageConfig{
						Enabled: boolPtr(true),
						Targets: []string{"http://127.0.0.1:18081/ok", "http://127.0.0.1:18082/ok"},
					},
				}
			},
			wantErr: true,
		},
		{
			name: "reject_loopback_localhost_by_default",
			mutate: func(c *Config) {
				c.Health = &HealthConfig{
					Outage: &HealthOutageConfig{
						Targets: []string{"http://localhost:18081/ok", "https://b.example/ok"},
					},
				}
			},
			wantErr: true,
		},
		{
			name: "accept_loopback_targets_when_opted_in_distinct_ports",
			mutate: func(c *Config) {
				c.Health = &HealthConfig{
					Outage: &HealthOutageConfig{
						Enabled:              boolPtr(true),
						AllowLoopbackTargets: boolPtr(true),
						Targets:              []string{"http://127.0.0.1:18081/ok", "http://127.0.0.1:18082/ok"},
					},
				}
			},
			wantErr: false,
		},
		{
			name: "reject_loopback_targets_same_host_port_different_scheme",
			mutate: func(c *Config) {
				c.Health = &HealthConfig{
					Outage: &HealthOutageConfig{
						Enabled:              boolPtr(true),
						AllowLoopbackTargets: boolPtr(true),
						Targets:              []string{"http://127.0.0.1:18081/a", "https://127.0.0.1:18081/b"},
					},
				}
			},
			wantErr: true,
		},
		{
			name: "reject_non_loopback_same_host_different_ports",
			mutate: func(c *Config) {
				c.Health = &HealthConfig{
					Outage: &HealthOutageConfig{
						Enabled: boolPtr(true),
						Targets: []string{"https://same.example:443/a", "https://same.example:8443/b"},
					},
				}
			},
			wantErr: true,
		},
		{
			name: "reject_single_outage_target_when_enabled",
			mutate: func(c *Config) {
				c.Health = &HealthConfig{
					Outage: &HealthOutageConfig{
						Enabled: boolPtr(true),
						Targets: []string{"https://only.example/204"},
					},
				}
			},
			wantErr: true,
		},
		{
			name: "reject_retention_daily_below_62",
			mutate: func(c *Config) {
				c.Metering = &MeteringConfig{RetentionDailyDays: intPtr(61)}
			},
			wantErr: true,
		},
		{
			name: "accept_retention_daily_62",
			mutate: func(c *Config) {
				c.Metering = &MeteringConfig{RetentionDailyDays: intPtr(62)}
			},
			wantErr: false,
		},
		{
			name: "accept_retention_hourly_93",
			mutate: func(c *Config) {
				c.Metering = &MeteringConfig{RetentionHourlyDays: intPtr(93)}
			},
			wantErr: false,
		},
		{
			name: "reject_retention_hourly_above_93",
			mutate: func(c *Config) {
				c.Metering = &MeteringConfig{RetentionHourlyDays: intPtr(94)}
			},
			wantErr: true,
		},
		{
			name: "reject_retention_events_below_7",
			mutate: func(c *Config) {
				c.Metering = &MeteringConfig{RetentionEventsDays: intPtr(6)}
			},
			wantErr: true,
		},
		{
			name: "reject_sample_interval_too_low",
			mutate: func(c *Config) {
				c.Metering = &MeteringConfig{SampleIntervalMS: intPtr(50)}
			},
			wantErr: true,
		},
		{
			name: "reject_cardinality_too_low",
			mutate: func(c *Config) {
				c.Metering = &MeteringConfig{MaxCardinalityPerDay: intPtr(50)}
			},
			wantErr: true,
		},
		{
			name: "reject_quota_warning_ge_critical",
			mutate: func(c *Config) {
				c.Health = &HealthConfig{
					Refresh: &HealthRefreshConfig{
						QuotaWarningPct:  intPtr(90),
						QuotaCriticalPct: intPtr(90),
					},
				}
			},
			wantErr: true,
		},
		{
			name: "reject_expiry_critical_ge_warning",
			mutate: func(c *Config) {
				c.Health = &HealthConfig{
					Refresh: &HealthRefreshConfig{
						ExpiryWarningDays:  intPtr(5),
						ExpiryCriticalDays: intPtr(5),
					},
				}
			},
			wantErr: true,
		},
		{
			name: "reject_min_consecutive_rounds_below_2",
			mutate: func(c *Config) {
				c.Health = &HealthConfig{
					Outage: &HealthOutageConfig{MinConsecutiveRounds: intPtr(1)},
				}
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected validation error, got nil")
				}
				if !errors.Is(err, ErrValidation) {
					t.Fatalf("expected ErrValidation (exit 3), got %v", err)
				}
			} else if err != nil {
				t.Fatalf("expected valid config, got %v", err)
			}
		})
	}
}

func TestV2UnitStoreControlErrorMappingAndRedaction(t *testing.T) {
	cases := []struct {
		code       string
		wantStatus int
		wantExit   int
	}{
		{"invalid_request", 400, 2},
		{"unauthorized", 401, 5},
		{"peer_identity_mismatch", 401, 5},
		{"not_found", 404, 3},
		{"route_not_found", 404, 6},
		{"route_unavailable", 409, 6},
		{"validation_failed", 422, 3},
		{"config_dir_mismatch", 422, 3},
		{"notify_delivery_failed", 502, 1},
		{"daemon_stopping", 503, 4},
		{"telemetry_snapshot_unavailable", 500, 1},
		{"telemetry_snapshot_corrupt", 500, 1},
		{"interrupted", 499, 130},
	}
	for _, tc := range cases {
		status, exit := ControlErrorStatus(tc.code)
		if status != tc.wantStatus || exit != tc.wantExit {
			t.Fatalf("ControlErrorStatus(%q) = (%d, %d), want (%d, %d)", tc.code, status, exit, tc.wantStatus, tc.wantExit)
		}
	}

	redactedURL := RedactWebhookURL("https://oapi.dingtalk.com/robot/send?access_token=SUPERSECRET123&sign=SIG456")
	if bytes.Contains([]byte(redactedURL), []byte("SUPERSECRET123")) || bytes.Contains([]byte(redactedURL), []byte("SIG456")) {
		t.Fatalf("RedactWebhookURL leaked token: %q", redactedURL)
	}
	if redactedURL != "https://oapi.dingtalk.com" {
		t.Fatalf("unexpected RedactWebhookURL output: %q", redactedURL)
	}
	slackRedacted := RedactWebhookURL("https://hooks.slack.com/services/" + "T000/B000/SECRETTOKEN")
	if slackRedacted != "https://hooks.slack.com" || bytes.Contains([]byte(slackRedacted), []byte("SECRETTOKEN")) {
		t.Fatalf("RedactWebhookURL leaked Slack path token: %q", slackRedacted)
	}

	redactedErr := Redact("authorization: Bearer topsecret999 access_token=abc12345 webhook_url=https://hooks.slack.com/services/" + "T0/B0/SECRET")
	for _, leak := range []string{"topsecret999", "abc12345", "SECRET"} {
		if bytes.Contains([]byte(redactedErr), []byte(leak)) {
			t.Fatalf("Redact leaked %q in %q", leak, redactedErr)
		}
	}
}
