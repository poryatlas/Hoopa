package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/poryatlas/hoopa/internal/doctor"
	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/readiness"
	"github.com/poryatlas/hoopa/internal/store"
)

const doctorReadLimit = 8 << 20

var (
	errDoctorReadLimit = errors.New("diagnostic response exceeds the read limit")
	errDoctorReply     = errors.New("invalid diagnostic response")
)

// A nil client is a pinned offline view. Discovery is never retried after an
// individual read failure or a publication change.
type doctorReader struct{ client *controlClient }

func (a App) openDoctorReader(paths store.Paths, offline bool) (*doctorReader, error) {
	if offline {
		state, err := paths.PrecheckStateOwnerReadOnly()
		if err != nil {
			return nil, store.ControlError("validation_failed", "Invalid diagnostic workspace", nil)
		}
		if state != nil {
			state.Close()
		}
		return &doctorReader{}, nil
	}
	c, err := a.openReadClient(paths, true)
	if errors.Is(err, ErrDaemonAbsentOrDead) {
		return &doctorReader{}, nil
	}
	if err != nil {
		return nil, doctorReadError(err)
	}
	return &doctorReader{client: c}, nil
}

func doctorReadError(err error) error {
	info := describeError(err)
	return &store.ErrorInfo{Code: info.Code, ExitCode: info.ExitCode, Message: "Cannot read trusted diagnostic evidence"}
}

// get counts the entire decoded envelope, including ignored data and trailing
// whitespace. A local sample limit must never hide an HTTP error.
func (r *doctorReader) get(ctx context.Context, path string, limit int64) (json.RawMessage, int64, error) {
	if ctx.Err() != nil {
		return nil, 0, ctx.Err()
	}
	if r.client == nil {
		return nil, 0, errDoctorReply
	}
	res, err := r.client.request(ctx, http.MethodGet, path, nil)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, doctorReadError(err)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized {
		return nil, 0, doctorReadError(ErrUnauthorized)
	}
	if res.StatusCode != http.StatusOK {
		limit = doctorReadLimit
	}
	limit = min(limit, int64(doctorReadLimit))
	input := io.LimitReader(res.Body, limit+1)
	var body []byte
	if path == "/v1/connections" && res.StatusCode == http.StatusOK {
		body, err = readConnectionBody(ctx, input, limit)
	} else {
		body, err = io.ReadAll(input)
	}
	n := int64(len(body))
	if ctx.Err() != nil {
		return nil, n, ctx.Err()
	}
	if errors.Is(err, errDoctorReadLimit) || n > limit && res.StatusCode == http.StatusOK {
		return nil, n, errDoctorReadLimit
	}
	if err != nil || n > limit {
		return nil, n, errDoctorReply
	}
	var env struct {
		Schema string           `json:"schema_version"`
		OK     *bool            `json:"ok"`
		Data   json.RawMessage  `json:"data"`
		Error  *store.ErrorInfo `json:"error"`
	}
	err = doctor.DecodeObjectContext(ctx, body, &env, false)
	if ctx.Err() != nil {
		return nil, n, ctx.Err()
	}
	if err != nil || env.Schema != store.SchemaVersion || env.OK == nil {
		return nil, n, errDoctorReply
	}
	if res.StatusCode == http.StatusOK && *env.OK && env.Error == nil && len(env.Data) > 0 && env.Data[0] == '{' {
		return env.Data, n, nil
	}
	if res.StatusCode == http.StatusServiceUnavailable && !*env.OK && env.Error != nil && len(env.Data) == 0 {
		switch env.Error.Code {
		case "daemon_offline", "daemon_stopping", "core_stopped":
			return nil, n, store.ControlError(env.Error.Code, "Diagnostic service unavailable", nil)
		}
	}
	return nil, n, errDoctorReply
}

func (r *doctorReader) read(ctx context.Context, paths store.Paths, report *doctor.Report, registrations map[string]string, generation uint64, snapshotID string) (bool, error) {
	var (
		data  json.RawMessage
		err   error
		drift bool
	)
	source := "offline_snapshot"
	if r.client == nil {
		h := notify.OfflineHealth(ctx, paths)
		report.Notify = &h
		for i := range report.Routes {
			v := readiness.Unknown("offline")
			report.Routes[i].Readiness = &v
		}
		data, err = readOfflineHealth(ctx, paths, meter.HealthQueryOptions{Source: source, DaemonState: "unknown"})
	} else {
		source = "live_daemon"
		data, _, err = r.get(ctx, "/v1/status", doctorReadLimit)
		if err == nil {
			drift, err = doctorStatusDrift(data, report, generation, snapshotID)
		}
		if err == nil {
			data, _, err = r.get(ctx, "/v1/health", doctorReadLimit)
		}
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if err != nil {
		return false, doctorReadError(err)
	}
	if len(data) > doctorReadLimit || doctor.ProjectHealth(report, data, source, registrations) != nil {
		if r.client == nil {
			return false, doctorReadError(meter.ErrTelemetrySnapshotCorrupt)
		}
		return false, doctorReadError(errDoctorReply)
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	return drift, nil
}

type doctorStatusRoute struct {
	Readiness     *store.RouteReadiness `json:"readiness"`
	Name          string                `json:"name"`
	Type          string                `json:"type"`
	Status        string                `json:"status"`
	Reason        *string               `json:"reason"`
	EmptyRejected *bool                 `json:"empty_rejected"`
	Port          *uint16               `json:"listen_port"`
}

// Status overlays published types on declarations. Use it to veto stale
// positive eligibility, never to promote a locally blocked route.
func doctorStatusDrift(data []byte, report *doctor.Report, generation uint64, snapshotID string) (bool, error) {
	var status struct {
		Notify     *notify.Health  `json:"notify"`
		Generation *uint64         `json:"generation"`
		Snapshot   json.RawMessage `json:"active_snapshot_id"`
		Verified   json.RawMessage `json:"verified_at"`
		Core       struct {
			State string `json:"state"`
		} `json:"core"`
		Routes []doctorStatusRoute `json:"routes"`
	}
	var id *string
	var verified *time.Time
	if json.Unmarshal(data, &status) != nil || status.Generation == nil || status.Routes == nil ||
		json.Unmarshal(status.Snapshot, &id) != nil || json.Unmarshal(status.Verified, &verified) != nil {
		return false, errDoctorReply
	}
	switch status.Core.State {
	case "healthy", "isolated", "degraded", "stopped":
	default:
		return false, errDoctorReply
	}
	if id != nil && *id == "" || id == nil && verified != nil {
		return false, errDoctorReply
	}
	drift := *status.Generation != generation || (id == nil && snapshotID != "") || (id != nil && *id != snapshotID)
	if report.Scope == "route" && len(report.Routes) == 1 && report.Routes[0].Type != nil && *report.Routes[0].Type == "external" && report.Routes[0].Availability.Reason == "declared" {
		// No managed publication is involved. The declaration and its effective
		// proxy/bypass settings are guarded separately by doctorGuardCheck.
		drift = false
	}
	rows := make(map[string]doctorStatusRoute, len(status.Routes))
	for _, r := range status.Routes {
		if _, dup := rows[r.Name]; dup || store.ValidateRouteName(r.Name) != nil || r.Reason == nil || r.EmptyRejected == nil ||
			(r.Type != "external" && r.Type != "pinned" && r.Type != "rule-routed") ||
			(r.Status != "available" && r.Status != "unavailable" && r.Status != "unpublished") ||
			(r.Type != "external" && r.Status == "available" && (r.Port == nil || *r.Port == 0)) {
			return false, errDoctorReply
		}
		rows[r.Name] = r
	}
	if report.Scope == "overview" && len(rows) != len(report.Routes) {
		drift = true
	}
	report.Notify = status.Notify
	for i, local := range report.Routes {
		live, ok := rows[local.Name]
		if !ok || local.Type == nil {
			drift = drift || ok != (local.Type != nil)
			continue
		}
		report.Routes[i].Readiness = live.Readiness
		if local.Snapshot != nil {
			at := local.Snapshot.VerifiedAt
			if (at == nil) != (verified == nil) || at != nil && !at.Equal(*verified) {
				drift = true
			}
		}
		if local.Availability.Status != "pass" {
			continue
		}
		if live.Type != *local.Type || live.Status != "available" || *live.EmptyRejected || (*live.Reason != "" && *live.Reason != "ok") {
			drift = true
		}
		if live.Type != "external" && (status.Core.State == "stopped" || status.Core.State == "isolated" ||
			live.Port != nil && local.Port != nil && *live.Port != *local.Port) {
			drift = true
		}
	}
	return drift, nil
}
