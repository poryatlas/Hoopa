package meter

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

// MaintenanceReport describes the input images, including on a successful
// restore. It never embeds database content, absolute paths or breaker keys.
type MaintenanceReport struct {
	Operation string     `json:"operation"`
	Live      string     `json:"live"`
	Snapshot  string     `json:"snapshot"`
	Source    string     `json:"source,omitempty"`
	Backup    string     `json:"backup,omitempty"`
	Breakers  string     `json:"breakers"`
	Applied   bool       `json:"applied"`
	GapStart  *time.Time `json:"gap_start,omitempty"`
	GapEnd    *time.Time `json:"gap_end,omitempty"`
}

var backupName = regexp.MustCompile(`^telemetry-backup-[A-Z2-7]{26,}$`)
var liveSidecars = []string{TelemetryDBFile + "-wal", TelemetryDBFile + "-shm", TelemetryDBFile + "-journal"}

// Maintenance takes the daemon's advisory lock before inspecting or replacing
// telemetry. Previews and checks never create a lock or any SQLite sidecars.
func Maintenance(ctx context.Context, paths store.Paths, operation, from string, apply bool) (MaintenanceReport, error) {
	r := MaintenanceReport{Operation: operation, Live: "missing", Snapshot: "missing", Breakers: "unknown"}
	if from != "" && (operation != "restore" || !backupName.MatchString(from)) {
		return r, store.ControlError("invalid_request", "Use a local telemetry backup ID", nil)
	}
	if operation != "check" && operation != "backup" && operation != "restore" {
		return r, store.ControlError("invalid_request", "Unknown telemetry operation", nil)
	}
	var root *store.Root
	if apply && operation != "check" {
		lock, err := paths.LockDaemon()
		if err != nil {
			return r, maintenanceLockError()
		}
		defer lock.Close()
		root = lock.Root()
	} else {
		var err error
		root, err = paths.PrecheckStateOwnerReadOnly()
		if err != nil {
			return r, maintenanceLockError()
		}
		if root != nil {
			defer root.Close()
			f, _, err := root.OpenFileVerifiedReadOnly(".daemon.lock")
			if err == nil {
				defer f.Close()
				if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
					return r, maintenanceLockError()
				}
			} else if !errors.Is(err, fs.ErrNotExist) {
				return r, maintenanceLockError()
			}
		}
	}
	if root == nil || ctx.Err() != nil {
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
		if operation != "check" {
			return r, store.ControlError("validation_failed", "No telemetry state", nil)
		}
		return r, nil
	}
	ledger, valid := maintenanceLedger(root)
	if valid {
		r.Breakers = "preserved"
	}
	source := root
	if from != "" {
		src, err := store.OpenDiagnosticRoot(filepath.Join(paths.StateDir, from))
		if err != nil || src == nil {
			return r, store.ControlError("validation_failed", "Private telemetry backup is unavailable", nil)
		}
		defer src.Close()
		source = src
		r.Source = from
	}
	live, state := inspectImage(ctx, root, TelemetryDBFile)
	if live != nil {
		live.Close()
	}
	r.Live = state
	// The immutable VFS cannot replay an uncheckpointed WAL. Never claim that
	// its base image is current or overwrite a potentially recoverable journal.
	for _, name := range liveSidecars {
		f, st, err := root.OpenFileVerifiedReadOnly(name)
		if err == nil {
			f.Close()
			if name != TelemetryDBFile+"-shm" && st.Size > 0 {
				r.Live = "journal_pending"
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			r.Live = "unsafe"
		}
	}
	image, state := inspectImage(ctx, source, TelemetryRODBFile)
	r.Snapshot = state
	now := time.Now().UTC()
	var resolved []breakerResolution
	if image != nil {
		defer image.Close()
		if published := image.meta.PublishedAt; published != nil {
			if stamp, err := ParseTimestamp(*published); err == nil && !stamp.IsZero() && !stamp.After(now) {
				r.GapStart = &stamp
				if last := image.meta.MeteringLastObservedAt; last != nil {
					if t, err := ParseTimestamp(*last); err == nil && t.Before(stamp) {
						r.GapStart = &t
					}
				}
			}
		}
		if r.GapStart == nil {
			r.Snapshot = "corrupt"
		}
		var ok bool
		resolved, ok = checkRestrictions(ctx, image.DB(), ledger, now)
		if !ok {
			r.Breakers = "unknown"
		}
	}
	if from != "" && image != nil {
		// The independent ledger may have been persisted before publication,
		// and the local snapshot may be newer than the selected backup.
		saved, ok := maintenanceLedger(source)
		if !ok || !coversLedger(ledger, saved, now) {
			r.Breakers = "unknown"
		}
		current, status := inspectImage(ctx, root, TelemetryRODBFile)
		if current != nil {
			defer current.Close()
			if _, ok := checkRestrictions(ctx, current.DB(), ledger, now); !ok {
				r.Breakers = "unknown"
			}
			if !coversDeliveries(ctx, current.DB(), image.DB()) {
				return r, store.ControlError("recovery_required", "Selected backup would lose notification delivery evidence. Restore from the current snapshot or a newer backup.", nil)
			}
		} else if status == "unsupported" || status == "unsafe" {
			return r, store.ControlError("recovery_required", "Cannot verify the current telemetry snapshot before restoring a backup.", nil)
		}
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	switch operation {
	case "check":
		r.GapStart = nil
		return r, nil
	case "backup":
		r.GapStart = nil
		if r.Live == "missing" && r.Snapshot == "missing" {
			return r, store.ControlError("validation_failed", "No telemetry files to back up", nil)
		}
	case "restore":
		if r.Breakers != "preserved" {
			return r, store.ControlError("recovery_required", "Cannot verify breakers.json. Preserve restrictions and repair the breaker ledger before restoring telemetry.", nil)
		}
		if r.Live != "missing" && r.Live != "corrupt" {
			return r, store.ControlError("validation_failed", "Restore needs a missing or corrupt live database without a pending journal. For an intact live database, restart the daemon to republish telemetry-ro.db.", map[string]any{"live": r.Live})
		}
		if r.Snapshot == "missing" {
			return r, store.ControlError("telemetry_snapshot_unavailable", "No published telemetry-ro.db. Select a known-good private backup with --from.", nil)
		}
		if image == nil || r.GapStart == nil || r.GapStart.After(now) {
			return r, store.ControlError("telemetry_snapshot_corrupt", "No verified published telemetry-ro.db. Preserve the original files and select a known-good private backup with --from.", nil)
		}
		r.GapEnd = &now
	}
	if !apply {
		return r, nil
	}
	backup, err := backupImages(ctx, root)
	if err != nil {
		return r, store.ControlError("internal_error", "Telemetry backup failed. Check permissions and free space. Original files were retained.", nil)
	}
	r.Backup = backup
	if operation == "restore" {
		if err := restoreImage(ctx, root, image, r, resolved); err != nil {
			return r, store.ControlError("recovery_required", "Restore incomplete. Keep the daemon stopped and run hoopa telemetry check before retrying.", map[string]any{"backup": backup})
		}
	}
	r.Applied = true
	return r, nil
}

func maintenanceLockError() error {
	return store.ControlError("validation_failed", "Stop the daemon and verify workspace ownership before telemetry maintenance", nil)
}

func inspectImage(ctx context.Context, root *store.Root, name string) (*OfflineReader, string) {
	f, st, err := root.OpenFileVerifiedReadOnly(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "missing"
	}
	if err != nil {
		return nil, "unsafe"
	}
	if st.Nlink != 1 {
		f.Close()
		return nil, "unsafe"
	}
	reader, _, err := openPinnedImage(ctx, f, st, name == TelemetryDBFile, nil)
	if errors.Is(err, errUnsupportedImage) {
		return nil, "unsupported"
	}
	if err != nil {
		return nil, "corrupt"
	}
	var check string
	var violations int
	db := reader.DB()
	if db.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&check) != nil || check != "ok" ||
		db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)").Scan(&violations) != nil || violations != 0 ||
		db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM telemetry_gaps WHERE start_at > end_at)
            OR EXISTS(SELECT 1 FROM meter_ticks WHERE started_at > observed_at)`).Scan(&violations) != nil || violations != 0 {
		reader.Close()
		return nil, "corrupt"
	}
	return reader, "ok"
}

// Publish the backup directory only after every existing file is durable.
// A partially copied directory cannot be selected with --from.
func backupImages(ctx context.Context, root *store.Root) (string, error) {
	name := "telemetry-backup-" + rand.Text()
	stage := "." + name
	dir, err := root.CreateDir(stage)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	names := append([]string{TelemetryDBFile, TelemetryRODBFile, store.BreakersFile}, liveSidecars...)
	defer func() {
		if err != nil {
			for _, n := range names {
				_ = root.RemoveFile(filepath.Join(stage, n))
			}
			_ = root.RemoveDir(stage)
		}
	}()
	for _, n := range names {
		var f *os.File
		f, _, err = root.OpenFileVerifiedReadOnly(n)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		err = copyImage(ctx, dir, n, f)
		f.Close()
		if err != nil {
			return "", err
		}
	}
	if err = dir.Sync(); err != nil {
		return "", err
	}
	if err = root.Rename(stage, name); err != nil {
		return "", err
	}
	return name, nil
}

func copyImage(ctx context.Context, dir *store.Root, name string, source *os.File) error {
	out, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	defer out.Close()
	buf := make([]byte, 128<<10)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := source.Read(buf)
		if n > 0 {
			if _, e := out.Write(buf[:n]); e != nil {
				return e
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	return out.Sync()
}

func restoreImage(ctx context.Context, root *store.Root, image *OfflineReader, r MaintenanceReport, resolved []breakerResolution) error {
	name := ".telemetry-restore-" + rand.Text()
	defer (&Store{stateRoot: root}).cleanupTempSnapshot(name)
	if err := copyImage(ctx, root, name, image.file); err != nil {
		return err
	}
	if err := markRecovery(ctx, filepath.Join(root.Path(), name), *r.GapStart, *r.GapEnd, resolved); err != nil {
		return err
	}
	staged, _ := inspectImage(ctx, root, name)
	if staged == nil {
		return errors.New("invalid staged telemetry")
	}
	defer staged.Close()
	if err := staged.file.Sync(); err != nil {
		return err
	}
	if err := root.WriteJSONAtomic(filepath.Join(r.Backup, "recovery-plan.json"), r); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, sidecar := range liveSidecars {
		if err := root.RemoveFile(sidecar); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return root.Rename(name, TelemetryDBFile)
}

func markRecovery(ctx context.Context, path string, start, end time.Time, resolved []breakerResolution) error {
	db, err := sql.Open("sqlite", sqliteFileURI(path, "mode=rw", "_pragma=foreign_keys(ON)", "_pragma=trusted_schema(OFF)"))
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Reconcile old occurrences without synthesizing recovery events or
	// notifications. The next real trip must be able to open a new incident.
	for _, b := range resolved {
		if _, err := tx.ExecContext(ctx, `UPDATE incidents SET state='resolved', resolved_at=?
			WHERE occurrence_id=? AND state='open'`, FormatTimestamp(b.at), b.id); err != nil {
			return err
		}
	}
	// This snapshot may predate successful sends. Never let a restart send
	// the old queue to external recipients without proof that it is unsent.
	if _, err := tx.ExecContext(ctx, `UPDATE channel_deliveries SET status='unconfirmed',ambiguity_flag=1,
        next_attempt_at=NULL,lease_until=NULL,claim_token='',completed_at=?,last_error='telemetry_restored'
        WHERE status IN ('pending','in_flight')`, FormatTimestamp(end)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO telemetry_gaps(segment_id,start_at,end_at,reason,continuous_upload,continuous_download)
        SELECT segment_id,?,?,'daemon_downtime',0,0 FROM metering_segments ORDER BY segment_id DESC LIMIT 1`,
		FormatTimestamp(start), FormatTimestamp(end)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE snapshot_meta SET published_at=NULL WHERE id=1"); err != nil {
		return err
	}
	if _, err := BumpCommitSeqTx(ctx, tx, nil, false); err != nil {
		return err
	}
	return tx.Commit()
}

// Use stricter validation than the normal legacy reader before replacing a
// database. A missing file is the canonical on-disk state for no restrictions.
func maintenanceLedger(root *store.Root) (store.BreakerState, bool) {
	var ledger store.BreakerState
	err := root.ReadJSON(store.BreakersFile, &ledger)
	if errors.Is(err, fs.ErrNotExist) {
		return ledger, true
	}
	if err != nil || ledger.SchemaVersion != store.SchemaVersion || ledger.Breakers == nil {
		return ledger, false
	}
	for k, b := range ledger.Breakers {
		if (b.ScopeKind != "route" && b.ScopeKind != "pool") || b.Target != k || k != b.ScopeKind+":"+b.ScopeName || store.ValidateRouteName(b.ScopeName) != nil {
			return ledger, false
		}
	}
	return ledger, true
}

type breakerResolution struct {
	id string
	at time.Time
}

// A saved trip must still be covered for its remaining lifetime, or have a
// demonstrably newer reset. A zero expiration denotes an indefinite trip.
func reconcileTrip(ledger store.BreakerState, target string, opened, until, now time.Time) (resolved time.Time, ok bool) {
	if reset := ledger.Baselines[target].ResetAt; !opened.IsZero() && reset.After(opened) && !reset.After(now) {
		return reset, true
	}
	if !until.IsZero() && !now.Before(until) {
		return until, true
	}
	b, active := ledger.Breakers[target]
	return time.Time{}, active && (b.ExpiresAt.IsZero() || (!until.IsZero() && !b.ExpiresAt.Before(until)))
}

func coversLedger(ledger, saved store.BreakerState, now time.Time) bool {
	for target, b := range saved.Breakers {
		if _, ok := reconcileTrip(ledger, target, b.TriggeredAt, b.ExpiresAt, now); !ok {
			return false
		}
	}
	return true
}

func checkRestrictions(ctx context.Context, db *sql.DB, ledger store.BreakerState, now time.Time) ([]breakerResolution, bool) {
	rows, err := db.QueryContext(ctx, `SELECT i.occurrence_id, i.scope_kind, i.scope_name, i.first_seen_at, json_extract(e.context_json,'$.expires_at')
        FROM incidents i LEFT JOIN events e ON e.occurrence_id=i.occurrence_id AND e.transition='opened'
        WHERE i.state='open' AND i.event_type='circuit_breaker'`)
	if err != nil {
		return nil, false
	}
	defer rows.Close()
	var resolved []breakerResolution
	for rows.Next() {
		var id, kind, name, first, expiry string
		if rows.Scan(&id, &kind, &name, &first, &expiry) != nil {
			return nil, false
		}
		until, err := ParseTimestamp(expiry)
		if err != nil {
			return nil, false
		}
		opened, err := ParseTimestamp(first)
		if err != nil || opened.IsZero() || !until.After(opened) {
			return nil, false
		}
		at, ok := reconcileTrip(ledger, kind+":"+name, opened, until, now)
		if !ok {
			return nil, false
		}
		if !at.IsZero() {
			resolved = append(resolved, breakerResolution{id, at})
		}
	}
	return resolved, rows.Err() == nil
}

// Readers use separate pinned-FD VFS handles. Compare immutable delivery keys
// without attaching a pathname or loading the full history into memory.
func coversDeliveries(ctx context.Context, current, selected *sql.DB) bool {
	rows, err := current.QueryContext(ctx, `SELECT event_id,channel_instance_id FROM channel_deliveries
		WHERE ambiguity_flag=1 OR status NOT IN ('failed','dropped')`)
	if err != nil {
		return false
	}
	defer rows.Close()
	find, err := selected.PrepareContext(ctx, `SELECT EXISTS(SELECT 1 FROM channel_deliveries
		WHERE event_id=? AND channel_instance_id=? AND (ambiguity_flag=1 OR status NOT IN ('failed','dropped')))`)
	if err != nil {
		return false
	}
	defer find.Close()
	for rows.Next() {
		var event, channel string
		var covered bool
		if rows.Scan(&event, &channel) != nil || find.QueryRowContext(ctx, event, channel).Scan(&covered) != nil || !covered {
			return false
		}
	}
	return rows.Err() == nil
}

func checkLivePresence(root *store.Root) error {
	var st unix.Stat_t
	err := unix.Fstatat(root.FD(), TelemetryDBFile, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err == nil && st.Size > 0 {
		return nil
	}
	return allowFreshLiveDB(root)
}

func allowFreshLiveDB(root *store.Root) error {
	var st unix.Stat_t
	if err := unix.Fstatat(root.FD(), TelemetryRODBFile, &st, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return store.ControlError("telemetry_live_unavailable", "Live telemetry.db is missing or empty. Preserve telemetry-ro.db, run hoopa telemetry check and preview hoopa telemetry restore.", map[string]any{"database": TelemetryDBFile})
}
