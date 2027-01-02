package deps

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/buildinfo"
	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const (
	legacyRingVersion = "0.2.2"
	migrationJournal  = "pair-migration.json"
	legacyBackup      = "hoopa-0.2.2"
)

// RingMigration switches an explicitly named CLI and its workspace companion.
// The separately run new CLI is the trust root for the new archive. An
// independent digest is required before running the old CLI, even on resume.
type RingMigration struct {
	To, CLI, OldCLISHA256, File string
}

func (m RingMigration) Valid() bool {
	return (m.To == buildinfo.Version || m.To == legacyRingVersion) && (m.To == buildinfo.Version) == (m.File != "") &&
		store.IsSHA256(m.OldCLISHA256) && filepath.IsAbs(m.CLI) && filepath.Clean(m.CLI) == m.CLI && filepath.Base(m.CLI) == "hoopa"
}

type RingMigrationResult struct {
	Version  string `json:"version"`
	Revision string `json:"revision"`
	Phase    string `json:"phase"`
	Lockdown bool   `json:"lockdown"`
}

// Keep only Ring declarations and the exact selection bytes. No identity,
// authorization, enrollment, telemetry or other runtime files are backed up.
type migrationRecord struct {
	Phase        string                `json:"phase"`
	To           string                `json:"to"`
	CLIPathHash  string                `json:"cli_path_hash"`
	OldCLI       string                `json:"old_cli_sha256"`
	NewCLI       string                `json:"new_cli_sha256"`
	Old          binselect.RingRelease `json:"old_release"`
	New          binselect.RingRelease `json:"new_release"`
	OldSelection []byte                `json:"old_selection"`
	Compatible   []byte                `json:"compatible_ring_config"`
	Source       []byte                `json:"source_ring_config"`
	Initialized  bool                  `json:"initialized"`
}

type migrationEnvelope struct {
	Record migrationRecord `json:"record"`
	SHA256 string          `json:"sha256"`
}

func (r migrationRecord) encode() ([]byte, error) {
	b, err := store.CanonicalJSON(r)
	if err != nil {
		return nil, err
	}
	return store.CanonicalJSON(migrationEnvelope{r, store.SHA256Hex(b)})
}

func readMigration(root *store.Root) (migrationRecord, error) {
	b, err := privateBytes(root, migrationJournal, 3<<20)
	if err != nil {
		return migrationRecord{}, err
	}
	var doc migrationEnvelope
	if json.Unmarshal(b, &doc) != nil {
		return migrationRecord{}, binselect.ErrInvalid
	}
	canonical, err := doc.Record.encode()
	if err != nil || !bytes.Equal(b, canonical) {
		return migrationRecord{}, binselect.ErrInvalid
	}
	switch doc.Record.Phase {
	case "verified", "stopped", "staged", "switched", "reverified":
		return doc.Record, nil
	default:
		return migrationRecord{}, binselect.ErrInvalid
	}
}

type ringMigration struct {
	RingMigration
	paths       store.Paths
	current     binselect.RingRelease
	runner      string
	checkpoint  func(string) error // test interruption after a durable change
	syncDirHook func(int) error    // test replacement for directory fsync
}

func MigrateRing(ctx context.Context, p store.Paths, req RingMigration) (result RingMigrationResult, err error) {
	current, ok := binselect.RingCatalog().Find(buildinfo.Version)
	runner, pathErr := os.Executable()
	if !ok || !current.Pinned() || pathErr != nil {
		return result, invalid("use a trusted packaged 0.2.3 CLI with embedded companion pins")
	}
	m := ringMigration{RingMigration: req, paths: p, current: current, runner: runner}
	result, err = m.run(ctx)
	var safe safeError
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if err != nil && !errors.As(err, &safe) {
		return result, invalid("cannot verify Ring migration evidence; keep the daemon stopped and retry with the same trusted media")
	}
	return result, err
}

func (m ringMigration) step(name string) error {
	if m.checkpoint != nil {
		return m.checkpoint(name)
	}
	return nil
}

func (m ringMigration) run(ctx context.Context) (out RingMigrationResult, err error) {
	up := m.To == buildinfo.Version
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if !m.Valid() || m.CLI == m.runner || !m.current.Pinned() || m.current.Version != buildinfo.Version {
		return out, invalid("use a separate 0.2.3 CLI, a trusted old CLI digest and the local companion archive for upgrade only")
	}
	// Authenticate the compressed archive and its single image even on reuse.
	var image []byte
	if up {
		image, err = ringArchive(ctx, m.current, m.File)
		if err != nil {
			return out, err
		}
	}
	src, err := openCLIParent(m.runner)
	if err != nil {
		return out, err
	}
	defer src.Close()
	newCLI, err := readCLI(src, filepath.Base(m.runner))
	if err != nil || !isCLI(newCLI) {
		return out, binselect.ErrInvalid
	}
	bin, err := openCLIParent(m.CLI)
	if err != nil {
		return out, err
	}
	defer bin.Close()
	p := m.paths
	for _, dir := range []string{p.ConfigDir, p.StateDir} {
		if strings.HasPrefix(m.CLI, dir+"/") {
			return out, invalid("the installed CLI must be outside the configuration and state directories")
		}
	}
	if err = p.PrecheckStateOwner(); err != nil {
		return out, err
	}
	state, err := store.OpenRoot(p.StateDir, false)
	if err != nil {
		return out, err
	}
	defer state.Close()
	lock, resume, err := migrationLock(state)
	if err != nil {
		return out, err
	}
	defer lock.Close()
	root, err := openRingRoot(p, false)
	if err != nil || root == nil {
		return out, invalid("a verified existing Ring installation is required")
	}
	defer root.Close()
	if unix.Flock(root.FD(), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return out, invalid("another dependency operation is in progress")
	}
	err = withRingStopped(p, func() error {
		if unix.Flock(int(bin.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
			return invalid("another CLI replacement is in progress")
		}
		cfg, err := p.LockConfigContext(ctx, true)
		if err != nil {
			return err
		}
		defer cfg.Close()
		var auth *store.RingStateStore
		if dir, openErr := state.OpenDir("ring"); openErr == nil {
			dir.Close()
			auth, err = store.OpenRingState(state)
			if err != nil {
				return err
			}
			defer auth.Close()
		} else if !errors.Is(openErr, fs.ErrNotExist) {
			return openErr
		}
		if store.CheckRingServiceRollback(state) != nil {
			return invalid("disable every Ring service and resolve pending stops before migrating")
		}
		record, err := readMigration(root)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return invalid("incomplete or inconsistent Ring recovery evidence")
		}
		completed := !resume && record.Phase == "reverified" && record.To == m.To
		record, err = m.switchPair(ctx, state, root, cfg.Root(), auth, bin, record, resume, completed, newCLI, image)
		if err != nil {
			return err
		}
		if auth != nil {
			snapshot, err := auth.Snapshot()
			if err != nil || !up && !snapshot.Lockdown.Active {
				return binselect.ErrInvalid
			}
			out.Lockdown = snapshot.Lockdown.Active
			if completed && !up {
				if err := m.syncRollbackState(state); err != nil {
					return err
				}
			}
		}
		fd := int(lock.Fd())
		if completed {
			var held, marker unix.Stat_t
			if !sameRingEntry(state.FD(), daemonLock, fd) ||
				unix.Fstat(fd, &held) != nil || held.Uid != uint32(os.Geteuid()) ||
				held.Mode != unix.S_IFREG|0600 || held.Nlink != 1 ||
				!errors.Is(unix.Fstatat(state.FD(), migrationBarrier, &marker, unix.AT_SYMLINK_NOFOLLOW), fs.ErrNotExist) {
				return binselect.ErrInvalid
			}
			if err := m.syncRoot(state); err != nil {
				return err
			}
		} else if err := m.removeBarrier(state, fd); err != nil {
			return err
		}
		out.Version, out.Revision, out.Phase = m.To, record.New.Revision, record.Phase
		if !up {
			out.Revision = record.Old.Revision
		}
		return nil
	})
	return out, err
}

func readRingDeclaration(dir *store.Root) ([]byte, error) {
	b, err := privateBytes(dir, store.RingConfigFile, store.RingConfigMaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err == nil {
		_, err = store.DecodeRingConfig(b)
	}
	return b, err
}

// A retry may see either side of an atomic replacement. Accept only the
// recorded bytes, and always repeat the final strict check on the live pair.
func (m ringMigration) switchPair(ctx context.Context, state, root, config *store.Root, auth *store.RingStateStore, bin *os.File, r migrationRecord, resume, completed bool, newCLI, image []byte) (migrationRecord, error) {
	active, err := readCLI(bin, "hoopa")
	if err != nil {
		return r, err
	}
	activeSum, newSum := store.SHA256Hex(active), store.SHA256Hex(newCLI)
	pathHash := store.SHA256Hex([]byte(m.CLI))
	sel, err := ringSelection(root)
	if err != nil {
		return r, err
	}
	raw, err := privateBytes(root, "selected.json", 8192)
	if err != nil {
		return r, err
	}
	declaration, err := readRingDeclaration(config)
	if err != nil {
		return r, err
	}
	up := m.To == buildinfo.Version
	if r.Phase == "" {
		if !up || resume {
			return r, invalid("no verified 0.2.2 recovery point")
		}
		r = migrationRecord{CLIPathHash: pathHash, OldCLI: m.OldCLISHA256, NewCLI: newSum, New: m.current}
	} else if r.New != m.current || r.Old.Version != legacyRingVersion ||
		r.OldCLI != m.OldCLISHA256 || r.NewCLI != newSum || r.CLIPathHash != pathHash ||
		r.Initialized && auth == nil || completed && r.Initialized != (auth != nil) ||
		!resume && r.Phase != "reverified" && r.Phase != "verified" {
		return r, invalid("incomplete or inconsistent Ring recovery evidence")
	}
	disk, err := ringInstalled(root, m.current)
	if err != nil {
		return r, err
	}
	targetSelection, err := store.CanonicalJSON(binselect.Selection{Current: buildinfo.Version, Previous: legacyRingVersion})
	if err != nil {
		return r, err
	}
	if !resume && !completed {
		if up && (sel.Current != legacyRingVersion || activeSum != r.OldCLI) ||
			!up && (disk == nil || !bytes.Equal(raw, targetSelection) || activeSum != newSum) || !isCLI(active) {
			return r, invalid("source CLI and selected companion must be the same trusted release")
		}
		if err := checkPair(ctx, m.paths, m.CLI, sel.Current); err != nil {
			return r, err
		}
		if up {
			r.Compatible, r.OldSelection = declaration, raw
		}
		r.Source, r.Initialized = declaration, auth != nil
	} else if resume && ((r.To != m.To && m.To != legacyRingVersion) ||
		(activeSum != r.OldCLI && activeSum != newSum) ||
		(!bytes.Equal(raw, r.OldSelection) && !bytes.Equal(raw, targetSelection)) ||
		(!bytes.Equal(declaration, r.Source) && !bytes.Equal(declaration, r.Compatible))) {
		return r, invalid("cannot prove an interrupted pair switch")
	}
	if err := verifyLegacy(root, &r.Old); err != nil {
		return r, invalid("the previously verified 0.2.2 companion is missing or has changed")
	}
	oldCLI, err := privateBytes(root, legacyBackup, binselect.MaxExecutable)
	if errors.Is(err, fs.ErrNotExist) && !resume && !completed && up {
		oldCLI = active
		err = root.WriteFileAtomic(legacyBackup, oldCLI, 0600)
	}
	if err != nil || store.SHA256Hex(oldCLI) != r.OldCLI || !isCLI(oldCLI) {
		return r, invalid("cannot verify the original CLI recovery image")
	}
	next := newCLI
	if !up {
		next, targetSelection = oldCLI, r.OldSelection
	}
	if completed {
		if up && disk == nil || !bytes.Equal(active, next) || !bytes.Equal(raw, targetSelection) ||
			!bytes.Equal(declaration, r.Compatible) {
			return r, invalid("cannot prove the completed Ring pair switch")
		}
		if !up && auth != nil {
			snapshot, err := auth.Snapshot()
			if err != nil || !snapshot.Lockdown.Active {
				return r, binselect.ErrInvalid
			}
		}
	}

	r.To = m.To
	save := func(phase string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		r.Phase = phase
		data, err := r.encode()
		if err != nil {
			return err
		}
		if err := root.WriteFileAtomic(migrationJournal, data, 0600); err != nil {
			return err
		}
		return m.step(phase)
	}
	if !completed {
		if !resume {
			if err := save("verified"); err != nil {
				return r, err
			}
			if err := unix.Linkat(state.FD(), daemonLock, state.FD(), migrationBarrier, 0); err != nil {
				return r, err
			}
		}
		if err := state.Sync(); err != nil {
			return r, err
		}
		if err := save("stopped"); err != nil {
			return r, err
		}
		if up && disk == nil {
			if _, err := publishRing(ctx, root, m.current, image, "file"); err != nil {
				return r, err
			}
		}
		if !up && auth != nil {
			// Preserve stop and identity state and make lockdown durable for
			// the old scheduler.
			snapshot, err := auth.Snapshot()
			if err != nil {
				return r, err
			}
			if !snapshot.Lockdown.Active {
				if err := auth.SetLockdown("offline_ring_rollback", time.Now()); err != nil {
					return r, err
				}
			} else if err := m.syncRollbackState(state); err != nil {
				return r, err
			}
		}
	}
	// Refuse an executing image even if its child never reached the
	// identity lock. Retain each non-truncating descriptor through verify.
	for _, version := range []string{legacyRingVersion, buildinfo.Version} {
		if version == buildinfo.Version && !up && disk == nil {
			continue
		}
		fd, err := holdRingImage(root, version)
		if err != nil {
			return r, err
		}
		defer unix.Close(fd)
	}
	if !completed {
		if err := save("staged"); err != nil {
			return r, err
		}
		if up && !bytes.Equal(declaration, r.Compatible) {
			return r, binselect.ErrInvalid
		}
	}
	// In the completed case the preflight proved equality for all three
	// files, so these calls only revalidate and sync the live entries.
	if err := m.switchPrivatePairFile(config, store.RingConfigFile, declaration, r.Compatible, store.RingConfigMaxBytes); err != nil {
		return r, err
	}
	if !completed {
		if err := m.step("configuration"); err != nil {
			return r, err
		}
	}
	if err := m.switchPrivatePairFile(root, "selected.json", raw, targetSelection, 8192); err != nil {
		return r, err
	}
	if !completed {
		if err := m.step("selection"); err != nil {
			return r, err
		}
	}
	if err := m.replaceCLI(bin, active, next); err != nil {
		return r, err
	}
	if !completed {
		if err := save("switched"); err != nil {
			return r, err
		}
	}
	after, err := readCLI(bin, "hoopa")
	if err != nil || !bytes.Equal(after, next) {
		return r, binselect.ErrInvalid
	}
	installed, err := readRingDeclaration(config)
	if err != nil || !bytes.Equal(installed, r.Compatible) {
		return r, binselect.ErrInvalid
	}
	if err := checkPair(ctx, m.paths, m.CLI, m.To); err != nil {
		return r, err
	}
	final, err := privateBytes(root, "selected.json", 8192)
	if err != nil || !bytes.Equal(targetSelection, final) || store.CheckRingServiceRollback(state) != nil {
		return r, binselect.ErrInvalid
	}
	if completed {
		return r, nil
	}
	err = save("reverified")
	return r, err
}

func (m ringMigration) syncRollbackState(state *store.Root) error {
	ringState, err := state.OpenDir("ring")
	if err != nil {
		return err
	}
	defer ringState.Close()
	return m.syncRoot(ringState)
}

func (m ringMigration) syncRoot(root *store.Root) error {
	if m.syncDirHook != nil {
		return m.syncDirHook(root.FD())
	}
	return root.Sync()
}
