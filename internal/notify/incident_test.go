package notify

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

func openNotifyTestStore(t *testing.T) (*meter.Store, *store.Root) {
	t.Helper()
	home := t.TempDir()
	paths, err := store.ResolvePaths(home)
	if err != nil {
		t.Fatal(err)
	}
	stateRoot, err := store.OpenRoot(paths.StateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stateRoot.Close() })
	s, err := meter.Open(context.Background(), stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, stateRoot
}

func TestV2UnitNotifyIncidentReplayLedgerAndTransitions(t *testing.T) {
	s, _ := openNotifyTestStore(t)
	ctx := context.Background()
	db := s.WriterDB()

	t1 := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)
	t3 := t1.Add(2 * time.Minute)
	t4 := t1.Add(3 * time.Minute)

	runTx := func(fn func(*sql.Tx)) {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		fn(tx)
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}

	const key = "route_outage:route-a"
	var firstOccID string

	// 1. open(A)
	runTx(func(tx *sql.Tx) {
		res, err := RecordObservationTx(ctx, tx, ObservationInput{
			IncidentKey:    key,
			EventType:      "route_outage",
			Severity:       SeverityWarning,
			ScopeKind:      "route",
			ScopeName:      "route-a",
			AffectedRoutes: []string{"route-a"},
			SourceKey:      "round:1:route-a",
			ObservedAt:     t1,
			Summary:        "route-a outage opened",
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Transition != TransitionOpened || res.Replayed {
			t.Fatalf("unexpected open(A) result: %+v", res)
		}
		firstOccID = res.OccurrenceID
	})

	// 2. continue(B) at same severity -> increments occurrence_count, zero extra events
	runTx(func(tx *sql.Tx) {
		res, err := RecordObservationTx(ctx, tx, ObservationInput{
			IncidentKey:    key,
			EventType:      "route_outage",
			Severity:       SeverityWarning,
			ScopeKind:      "route",
			ScopeName:      "route-a",
			AffectedRoutes: []string{"route-a"},
			SourceKey:      "round:2:route-a",
			ObservedAt:     t2,
			Summary:        "route-a still down",
		})
		if err != nil {
			t.Fatal(err)
		}
		if !res.Continued || res.EventID != "" || res.OccurrenceID != firstOccID {
			t.Fatalf("unexpected continue(B) result: %+v", res)
		}
	})

	// 3. replay(A) while still open -> strict no-op, occurrence_count remains 2
	runTx(func(tx *sql.Tx) {
		res, err := RecordObservationTx(ctx, tx, ObservationInput{
			IncidentKey: key,
			EventType:   "route_outage",
			Severity:    SeverityCritical, // must NOT mutate severity on replay!
			ScopeKind:   "route",
			ScopeName:   "route-a",
			SourceKey:   "round:1:route-a",
			ObservedAt:  t3,
			Summary:     "replayed A",
		})
		if err != nil {
			t.Fatal(err)
		}
		if !res.Replayed || res.OccurrenceID != firstOccID {
			t.Fatalf("expected replay(A) no-op, got %+v", res)
		}
	})

	var count int
	var sev, lastSeen string
	if err := db.QueryRowContext(ctx, `SELECT occurrence_count, severity, last_seen_at FROM incidents WHERE occurrence_id = ?`, firstOccID).Scan(&count, &sev, &lastSeen); err != nil {
		t.Fatal(err)
	}
	if count != 2 || sev != SeverityWarning || lastSeen != meter.FormatTimestamp(t2) {
		t.Fatalf("same-occurrence replay mutated incident: count=%d sev=%s lastSeen=%s", count, sev, lastSeen)
	}

	// 4. recover(R)
	runTx(func(tx *sql.Tx) {
		res, err := ResolveIncidentTx(ctx, tx, ResolveInput{
			IncidentKey: key,
			SourceKey:   "round:3:route-a:recovered",
			ResolvedAt:  t3,
			Summary:     "route-a recovered",
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Transition != TransitionRecovered || res.OccurrenceID != firstOccID {
			t.Fatalf("unexpected recover(R) result: %+v", res)
		}
	})

	// 5. Post-recovery replay(B) -> MUST be a strict no-op and NEVER open a phantom second occurrence!
	runTx(func(tx *sql.Tx) {
		res, err := RecordObservationTx(ctx, tx, ObservationInput{
			IncidentKey: key,
			EventType:   "route_outage",
			Severity:    SeverityCritical,
			ScopeKind:   "route",
			ScopeName:   "route-a",
			SourceKey:   "round:2:route-a",
			ObservedAt:  t4,
			Summary:     "late replay of B after recovery",
		})
		if err != nil {
			t.Fatal(err)
		}
		if !res.Replayed || res.OccurrenceID != firstOccID {
			t.Fatalf("expected post-recovery replay(B) no-op, got %+v", res)
		}
	})

	var totalIncidents, totalEvents int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM incidents WHERE incident_key = ?`, key).Scan(&totalIncidents); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE occurrence_id = ?`, firstOccID).Scan(&totalEvents); err != nil {
		t.Fatal(err)
	}
	if totalIncidents != 1 || totalEvents != 2 {
		t.Fatalf("post-recovery replay corrupted ledger: incidents=%d events=%d (want 1, 2)", totalIncidents, totalEvents)
	}

	// 6. Escalation + Supersede path on a second incident.
	const key2 = "route_outage:route-b"
	var occ2 string
	runTx(func(tx *sql.Tx) {
		res, err := RecordObservationTx(ctx, tx, ObservationInput{
			IncidentKey: key2,
			EventType:   "quota_threshold",
			Severity:    SeverityWarning,
			ScopeKind:   "subscription",
			ScopeName:   "0123456789abcdef0123456789abcdef",
			SourceKey:   "quota:1",
			ObservedAt:  t1,
			Summary:     "quota warning",
		})
		if err != nil {
			t.Fatal(err)
		}
		occ2 = res.OccurrenceID
	})
	runTx(func(tx *sql.Tx) {
		res, err := RecordObservationTx(ctx, tx, ObservationInput{
			IncidentKey: key2,
			EventType:   "quota_threshold",
			Severity:    SeverityCritical,
			ScopeKind:   "subscription",
			ScopeName:   "0123456789abcdef0123456789abcdef",
			SourceKey:   "quota:2",
			ObservedAt:  t2,
			Summary:     "quota critical",
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Transition != TransitionEscalated || res.Severity != SeverityCritical {
			t.Fatalf("expected escalated transition, got %+v", res)
		}
	})
	runTx(func(tx *sql.Tx) {
		res, err := SupersedeIncidentTx(ctx, tx, SupersedeInput{
			IncidentKey:              key2,
			SupersededByOccurrenceID: firstOccID,
			SourceKey:                "quota:3:superseded",
			ObservedAt:               t3,
			Summary:                  "superseded by parent outage",
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Transition != TransitionSuperseded || res.OccurrenceID != occ2 {
			t.Fatalf("expected superseded transition, got %+v", res)
		}
	})

	// 7. Verify SQLite structural uniqueness index idx_events_occ_transition rejects a second 'opened' event on occ2.
	_, dupErr := db.ExecContext(ctx, `
		INSERT INTO events (
			event_id, source_key, occurrence_id, transition,
			event_type, severity, scope_kind, scope_name,
			summary, context_json, diagnostic_command, doctor_command, created_at
		) VALUES ('evt_dup', 'src_dup', ?, 'opened', 'quota_threshold', 'warning', 'subscription', 's', 'dup', '{}', 'hoopa events', 'hoopa doctor', ?)
	`, occ2, meter.FormatTimestamp(t4))
	if dupErr == nil {
		t.Fatal("expected idx_events_occ_transition to reject duplicate opened transition")
	}
}

func TestV2UnitNotifyIncidentProvenanceAndRollbackImporters(t *testing.T) {
	s, stateRoot := openNotifyTestStore(t)
	ctx := context.Background()

	// Stage two content-addressed provenance docs and write pending pub handoffs out of order.
	id1, err := store.StageProvenance(stateRoot, store.PublicationProvenance{
		SnapshotID: "snap1",
		Subscriptions: []store.ProvenanceSubscription{
			{Name: "sub-a", RegistrationID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", PayloadSHA256: "h1", AllNodes: []string{"n1"}},
		},
		Routes: []store.ProvenanceRoute{
			{Name: "r1", Type: "pinned", EligibleCandidates: []string{"n1"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	id2, err := store.StageProvenance(stateRoot, store.PublicationProvenance{
		SnapshotID: "snap1",
		Subscriptions: []store.ProvenanceSubscription{
			{Name: "sub-a", RegistrationID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", PayloadSHA256: "h1", AllNodes: []string{"n1"}},
		},
		Routes: []store.ProvenanceRoute{
			{Name: "r1", Type: "pinned", EligibleCandidates: []string{"n1"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if id1 == id2 {
		t.Fatalf("expected distinct provenance IDs for same snapshot_id with re-registered sub: %s vs %s", id1, id2)
	}

	// Write generation 3 BEFORE generation 2 to prove settlement-ordered import.
	if err := store.WritePendingPubEvent(stateRoot, store.PendingPubEvent{
		TxID:            "0000000000000003",
		Operation:       "apply",
		Generation:      3,
		SnapshotID:      "snap1",
		ProvenanceID:    id2,
		ProvenanceKnown: true,
		PublishedAt:     time.Date(2026, 5, 1, 10, 2, 0, 0, time.UTC),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.WritePendingPubEvent(stateRoot, store.PendingPubEvent{
		TxID:            "0000000000000002",
		Operation:       "apply",
		Generation:      2,
		SnapshotID:      "snap1",
		ProvenanceID:    id1,
		ProvenanceKnown: true,
		PublishedAt:     time.Date(2026, 5, 1, 10, 1, 0, 0, time.UTC),
	}); err != nil {
		t.Fatal(err)
	}

	imported, maxSeq, err := meter.ImportPendingProvenance(ctx, s)
	if err != nil {
		t.Fatalf("ImportPendingProvenance: %v", err)
	}
	if imported != 2 || maxSeq != 2 {
		t.Fatalf("expected imported=2 maxSeq=2, got imported=%d maxSeq=%d", imported, maxSeq)
	}

	// Verify publication_seq=1 is gen 2 (id1) and publication_seq=2 is gen 3 (id2).
	var gotTx1, gotTx2 string
	if err := s.WriterDB().QueryRowContext(ctx, `SELECT tx_id FROM publication_provenance WHERE publication_seq = 1`).Scan(&gotTx1); err != nil {
		t.Fatal(err)
	}
	if err := s.WriterDB().QueryRowContext(ctx, `SELECT tx_id FROM publication_provenance WHERE publication_seq = 2`).Scan(&gotTx2); err != nil {
		t.Fatal(err)
	}
	if gotTx1 != "0000000000000002" || gotTx2 != "0000000000000003" {
		t.Fatalf("wrong settlement import order: seq1=%s seq2=%s", gotTx1, gotTx2)
	}
	// Pending pub files must be unlinked after commit.
	leftPub, err := store.ListPendingEvents(stateRoot, "pub-")
	if err != nil || len(leftPub) != 0 {
		t.Fatalf("expected 0 remaining pub handoffs, got %v (err=%v)", leftPub, err)
	}

	// Write a rollback handoff and import twice (re-creating file to prove ON CONFLICT(source_key) DO NOTHING idempotency).
	rbEv := store.PendingRollbackEvent{
		TxID:               "0000000000000004",
		Operation:          "apply",
		Outcome:            "rolled_back",
		Generation:         4,
		SnapshotID:         "snap1",
		PreviousSnapshotID: "snap1",
		CompletedAt:        time.Date(2026, 5, 1, 10, 5, 0, 0, time.UTC),
		Error:              store.ControlError("apply_rolled_back", "controller reload failed", nil),
	}
	if err := store.WritePendingRollbackEvent(stateRoot, rbEv); err != nil {
		t.Fatal(err)
	}
	rbCount, err := meter.ImportPendingRollbacks(ctx, s, func(ctx context.Context, tx *sql.Tx, ev store.PendingRollbackEvent) (bool, error) {
		res, err := RecordRollbackEventTx(ctx, tx, ev)
		return !res.Replayed && res.EventID != "", err
	})
	if err != nil || rbCount != 1 {
		t.Fatalf("first rollback import failed: count=%d err=%v", rbCount, err)
	}
	// Re-write exact same handoff to simulate crash between SQLite commit and unlink.
	if err := store.WritePendingRollbackEvent(stateRoot, rbEv); err != nil {
		t.Fatal(err)
	}
	rbCount2, err := meter.ImportPendingRollbacks(ctx, s, func(ctx context.Context, tx *sql.Tx, ev store.PendingRollbackEvent) (bool, error) {
		res, err := RecordRollbackEventTx(ctx, tx, ev)
		return !res.Replayed && res.EventID != "", err
	})
	if err != nil || rbCount2 != 0 {
		t.Fatalf("replayed rollback import should be 0 new rows, got count=%d err=%v", rbCount2, err)
	}
	var totalRB int
	if err := s.WriterDB().QueryRowContext(ctx, `
		SELECT COUNT(*) FROM events WHERE event_type = 'apply_rolled_back' AND severity = 'warning' AND source_key = ?
	`, "automatic_rollback:"+rbEv.TxID).Scan(&totalRB); err != nil {
		t.Fatal(err)
	}
	if totalRB != 1 {
		t.Fatalf("expected 1 apply_rolled_back event after replay, got %d", totalRB)
	}
}
