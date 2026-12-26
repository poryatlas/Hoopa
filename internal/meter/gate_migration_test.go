package meter

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestV4EventsGateMigration(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		outage, incidents, evt bool
	}{
		{"v0.2.2", true, true, true},
		{"outage_only", true, false, false},
		{"incidents_only", false, true, false},
		{"events_only", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			paths, err := store.ResolvePaths(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			stateRoot, err := store.OpenRoot(paths.StateDir, true)
			if err != nil {
				t.Fatal(err)
			}
			defer stateRoot.Close()

			const gate = "('route', 'subscription', 'pool', 'core', 'gate')"
			const legacy = "('route', 'subscription', 'pool', 'core')"
			ddl := schemaDDL
			if tc.evt {
				last := strings.LastIndex(ddl, gate)
				ddl = ddl[:last] + legacy + ddl[last+len(gate):]
			}
			if tc.incidents {
				ddl = strings.Replace(ddl, gate, legacy, 1)
			}
			if tc.outage {
				ddl = strings.Replace(ddl, "'unknown', 'ineligible'", "'unknown'", 1)
			}
			raw, err := sql.Open("sqlite", sqliteFileURI(filepath.Join(stateRoot.Path(), TelemetryDBFile), "_pragma=foreign_keys(ON)"))
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			exec := func(db *sql.DB, stmt string, args ...any) {
				t.Helper()
				if _, err := db.ExecContext(ctx, stmt, args...); err != nil {
					t.Fatal(err)
				}
			}
			checkCount := func(db *sql.DB, want int, query string) {
				t.Helper()
				var count int
				if err := db.QueryRowContext(ctx, query).Scan(&count); err != nil || count != want {
					t.Fatalf("%s: got %d, want %d (err=%v)", query, count, want, err)
				}
			}
			exec(raw, ddl)
			exec(raw, `INSERT INTO snapshot_meta(id, schema_version, commit_seq, has_observations)
				VALUES (1, 1, 5, 1);
				INSERT INTO outage_rounds(round_id, trigger_kind, started_at, epoch_key, qualifying_targets_json, execution_status, direct_check_outcome, outcome)
				VALUES (9, 'manual', '2026-01-01T00:00:00Z', 'epoch', '[]', 'completed', 'ok', 'completed');`)
			for i, kind := range []string{"route", "subscription", "pool", "core"} {
				id := fmt.Sprintf("legacy-%d", i)
				if kind != "core" {
					exec(raw, `INSERT INTO outage_state(scope_kind, scope_name, availability_state, reason, last_round_id)
						VALUES (?, ?, 'healthy', 'legacy_history', 9)`, kind, id)
				}
				exec(raw, `INSERT INTO incidents(occurrence_id, incident_key, event_type, severity, scope_kind, scope_name, affected_routes_json, state, occurrence_count, last_source_key, first_seen_at, last_seen_at)
					VALUES (?, ?, 'old_incident', 'warning', ?, ?, '["work"]', 'open', 2, ?, '2026-01-01T00:00:00Z', '2026-01-01T00:01:00Z')`, id, id, kind, id, id)
				exec(raw, `INSERT INTO incident_observations(incident_key, source_key, occurrence_id, observed_at)
					VALUES (?, ?, ?, '2026-01-01T00:00:00Z')`, id, id, id)
				exec(raw, `INSERT INTO events(event_id, source_key, occurrence_id, transition, event_type, severity, scope_kind, scope_name, summary, context_json, diagnostic_command, doctor_command, created_at)
					VALUES (?, ?, ?, 'opened', 'old_incident', 'warning', ?, ?, 'Legacy event', '{}', 'hoopa events', 'hoopa doctor', '2026-01-01T00:00:00Z')`, id, id, id, kind, id)
				exec(raw, `INSERT INTO channel_deliveries(event_id, channel_instance_id, channel_name, channel_type, frozen_target_json, status, max_attempts)
					VALUES (?, 'builtin-terminal-log', 'terminal-log', 'terminal-log', '{}', 'confirmed', 1)`, id)
			}
			exec(raw, `UPDATE sqlite_sequence SET seq = 40 WHERE name = 'events';
				CREATE INDEX legacy_outage_reason ON outage_state(reason);
				CREATE INDEX legacy_incident_scope ON incidents(scope_name);
				CREATE TABLE legacy_event_audit(event_id TEXT REFERENCES events(event_id));
				CREATE TRIGGER legacy_event_trigger AFTER INSERT ON events BEGIN
					INSERT INTO legacy_event_audit VALUES (NEW.event_id);
				END;
				CREATE VIEW legacy_events_view AS SELECT event_id FROM events;`)
			if tc.outage {
				if _, err := raw.ExecContext(ctx, `INSERT INTO outage_state(scope_kind, scope_name, availability_state)
					VALUES ('pool', 'private', 'ineligible')`); err == nil {
					t.Fatal("legacy pool outage_state accepted ineligible")
				}
			}
			if err := raw.Close(); err != nil {
				t.Fatal(err)
			}

			s, err := Open(ctx, stateRoot)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if !s.IsDirty() {
				t.Fatal("migration did not mark the read-only snapshot dirty")
			}
			db := s.WriterDB()
			exec(db, `INSERT INTO outage_state(scope_kind, scope_name, availability_state, reason)
				VALUES ('pool', 'private', 'ineligible', 'private_tailscale_outbound');
				INSERT INTO incidents(occurrence_id, incident_key, event_type, severity, scope_kind, scope_name, affected_routes_json, state, last_source_key, first_seen_at, last_seen_at)
				VALUES ('gate1', 'gate_expiring:preview', 'gate_expiring', 'warning', 'gate', 'preview', '[]', 'open', 'gate1', '2026-01-01T01:00:00Z', '2026-01-01T01:00:00Z');
				INSERT INTO events(event_id, source_key, occurrence_id, transition, event_type, severity, scope_kind, scope_name, summary, context_json, diagnostic_command, doctor_command, created_at)
				VALUES ('gate1', 'gate1', 'gate1', 'opened', 'gate_expiring', 'warning', 'gate', 'preview', 'Gate expiring', '{}', 'hoopa gate status', 'hoopa doctor', '2026-01-01T01:00:00Z');`)
			checkHistory := func(db *sql.DB) {
				t.Helper()
				checkCount(db, 4, `SELECT COUNT(DISTINCT i.scope_kind) FROM incidents i
					JOIN incident_observations o USING (occurrence_id)
					JOIN events e USING (occurrence_id)
					JOIN channel_deliveries d USING (event_id)
					WHERE i.occurrence_count = 2 AND i.affected_routes_json = '["work"]'
						AND i.scope_kind = e.scope_kind AND e.summary = 'Legacy event' AND d.status = 'confirmed'`)
				checkCount(db, 3, `SELECT COUNT(DISTINCT scope_kind) FROM outage_state JOIN outage_rounds ON last_round_id = round_id WHERE reason = 'legacy_history'`)
				checkCount(db, 1, `SELECT COUNT(*) FROM outage_state WHERE scope_name = 'private' AND availability_state = 'ineligible'`)
				checkCount(db, 1, `SELECT COUNT(*) FROM events WHERE event_id = 'gate1' AND event_seq = 41`)
				checkCount(db, 1, `SELECT COUNT(*) FROM legacy_event_audit WHERE event_id = 'gate1'`)
				checkCount(db, 5, `SELECT COUNT(*) FROM legacy_events_view`)
				checkCount(db, 5, `SELECT COUNT(*) FROM sqlite_master WHERE name IN ('legacy_outage_reason', 'legacy_incident_scope', 'legacy_event_trigger', 'idx_incidents_open', 'idx_events_occ_transition')`)
				checkCount(db, 0, `SELECT COUNT(*) FROM pragma_foreign_key_check`)
			}
			checkHistory(db)
			checkCount(db, 1, `PRAGMA foreign_keys`)
			if err := s.PublishReadOnlySnapshot(ctx, PublishOptions{}); err != nil {
				t.Fatal(err)
			}
			offline, offlineState, err := OpenOfflineSnapshot(ctx, paths)
			if err != nil || offlineState != OfflineStateReady {
				t.Fatalf("open published snapshot: state=%v err=%v", offlineState, err)
			}
			defer offline.Close()
			checkHistory(offline.DB())
			if _, err := offline.DB().ExecContext(ctx, `DELETE FROM events`); err == nil {
				t.Fatal("published snapshot accepted a write")
			}

			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := Open(ctx, stateRoot)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			checkHistory(reopened.WriterDB())
			checkCount(reopened.WriterDB(), 6, `SELECT commit_seq FROM snapshot_meta WHERE id = 1`)
			if reopened.IsDirty() {
				t.Fatal("idempotent reopen changed telemetry")
			}
		})
	}
}
