package ring

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

const (
	migrationJournal = "ring/migration_transaction.json"
	migrationMarker  = "ring/migration_complete.sha256"
	migrationBackup  = "ring/migration-backup"
)

// The journal is outside snapshot history. Its input hashes bind retries to
// one private backup, and its output hashes distinguish an interrupted rename
// from a concurrent edit. Never refresh the transition daemon's receipt.
type migrationTransaction struct {
	Version      string            `json:"schema_version"`
	Stage        string            `json:"stage"`
	Backup       string            `json:"backup"`
	Inputs       map[string]string `json:"inputs"`
	SealedInputs map[string]string `json:"sealed_inputs"`
	Outputs      map[string]string `json:"outputs"`
	Receipt      string            `json:"cleanup_receipt_sha256"`
	Origin       string            `json:"origin"`
	Snapshots    map[string]string `json:"snapshots"`
	Userspace    bool              `json:"userspace"`
	Checksum     string            `json:"checksum,omitempty"`
}

func (tx migrationTransaction) checksum() string {
	tx.Checksum = ""
	return digestLegacy(tx)
}

func (tx *migrationTransaction) record(state *store.Root) error {
	tx.Checksum = tx.checksum()
	return state.WriteJSONAtomic(migrationJournal, tx)
}

func readMigration(state *store.Root) (*migrationTransaction, bool, error) {
	if state == nil {
		return nil, false, nil
	}
	var dir unix.Stat_t
	err := unix.Fstatat(state.FD(), "ring", &dir, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil || int(dir.Uid) != os.Geteuid() || dir.Mode != unix.S_IFDIR|0700 {
		return nil, false, errLegacyEvidence
	}
	b, stamp, err := readEvidence(state, migrationJournal)
	if err != nil {
		return nil, false, err
	}
	marker, ref, err := readEvidence(state, migrationMarker)
	if err != nil {
		return nil, false, err
	}
	if stamp == "" && ref == "" {
		// A backup with no matching intent is never a clean new workspace.
		if err := unix.Fstatat(state.FD(), migrationBackup, &dir, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, fs.ErrNotExist) {
			return nil, false, errLegacyEvidence
		}
		return nil, false, nil
	}
	var tx migrationTransaction
	if json.Unmarshal(b, &tx) != nil || tx.Version != "v1" || tx.Backup != migrationBackup ||
		tx.Inputs == nil || tx.SealedInputs == nil || !store.IsSHA256(tx.Receipt) || !store.IsSHA256(tx.Origin) ||
		!store.IsSHA256(tx.Outputs[store.RingConfigFile]) || store.SHA256Hex(b) != digestLegacy(tx) || tx.Checksum != tx.checksum() {
		return nil, false, errLegacyEvidence
	}
	switch tx.Stage {
	case "backup", "ring.yaml", "routes.yaml", "retire", "initialize", "commit":
	default:
		return nil, false, errLegacyEvidence
	}
	if ref != "" && (tx.Stage != "commit" || string(marker) != digestLegacy(tx)) {
		return nil, false, errLegacyEvidence
	}
	return &tx, ref != "", nil
}

func newReport() MigrationReport {
	return MigrationReport{Scopes: []LegacyScope{}, Blockers: []MigrationBlocker{}, ManualActions: []string{}, Preview: []PreviewItem{}}
}

// ApplyLegacyMigration always obtains its own locks, in daemon/config order.
// Blockers are returned as report data, just like ScanLegacyWorkspace.
func ApplyLegacyMigration(ctx context.Context, o ScanOptions) (MigrationReport, error) {
	r := newReport()
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	lock, err := o.Paths.LockDaemon()
	if err != nil {
		r.block("legacy_serve_unverified", "", "", "Stop the daemon and managed core and verify exclusive workspace access.")
		return r, nil
	}
	defer lock.Close()
	o.WorkspaceLock = lock
	cfg, err := o.Paths.LockConfigContext(ctx, true)
	if err != nil {
		r.unverified("")
		return r, ctx.Err()
	}
	defer cfg.Close()
	state := lock.Root()
	tx, complete, err := readMigration(state)
	if err != nil || !offlineMigration(o.Paths, state) {
		r.unverified("")
		return r, ctx.Err()
	}
	if complete {
		return ScanLegacyWorkspace(ctx, o)
	}
	if tx == nil {
		r, err = ScanLegacyWorkspace(ctx, o)
		if err != nil || !r.Ready || r.LegacyPresent == nil || !*r.LegacyPresent {
			return r, err
		}
	}
	if err = convertOffline(ctx, o, cfg.Root(), state, tx, &r); err != nil {
		r.Ready = false
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
		if len(r.Blockers) == 0 {
			r.unverified("")
		}
		if errors.Is(err, errLegacyEvidence) {
			return r, nil
		}
		return r, err
	}
	r.Ready = true
	r.committed = true
	return r, nil
}

func offlineMigration(p store.Paths, state *store.Root) bool {
	for _, path := range []string{filepath.Join(p.RuntimeDir, store.DaemonDiscoveryFile), filepath.Join(p.StateDir, "core.json"), filepath.Join(p.StateDir, LegacyMaintenanceFile)} {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			return false
		}
	}
	tx, err := store.ReadApplyTransaction(state)
	if err != nil || tx != nil {
		return false
	}
	current, err := store.ReadRuntimeState(state, p.ConfigDir)
	return err == nil && current.CoreHealth == "stopped"
}

// Only regular, owner-private files are backed up. Lock descriptors, write
// temporaries and node identities are never migration inputs.
func configHashes(root *store.Root) (map[string]string, error) {
	out := map[string]string{}
	var walk func(string, int) error
	walk = func(dir string, depth int) error {
		if depth > 12 {
			return errLegacyEvidence
		}
		names, err := root.ReadDirNames(dir)
		if err != nil {
			return err
		}
		for _, name := range names {
			if strings.HasPrefix(name, ".hoopa-write-") || dir == "." && (name == ".config.lock" || name == ".sub-retire.lock") {
				continue
			}
			if name == "tailscaled.state" || len(out) >= 10000 {
				return errLegacyEvidence
			}
			path := filepath.Join(dir, name)
			var st unix.Stat_t
			if unix.Fstatat(root.FD(), path, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || int(st.Uid) != os.Geteuid() {
				return errLegacyEvidence
			}
			if st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Mode&0777 == 0700 {
				if err := walk(path, depth+1); err != nil {
					return err
				}
				continue
			}
			data, stamp, err := readEvidence(root, path)
			if err != nil || stamp == "" {
				return errLegacyEvidence
			}
			out[path] = store.SHA256Hex(data)
		}
		return nil
	}
	return out, walk(".", 0)
}

func backupMigration(ctx context.Context, cfg, state *store.Root, tx migrationTransaction) error {
	// Before resuming any writes, reject a replaced or non-private backup.
	if err := legacyTree(state, migrationBackup, map[string]string{}, 0); err != nil {
		return errLegacyEvidence
	}
	backup, err := state.MkdirAll(migrationBackup + "/config")
	if err != nil {
		return err
	}
	defer backup.Close()
	for name, hash := range tx.Inputs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		b, stamp, err := readEvidence(backup, name)
		if err != nil {
			return errLegacyEvidence
		}
		if stamp != "" {
			if store.SHA256Hex(b) != hash {
				return errLegacyEvidence
			}
			continue
		}
		if tx.Stage != "backup" {
			return errLegacyEvidence
		}
		b, stamp, err = readEvidence(cfg, name)
		if err != nil || stamp == "" || store.SHA256Hex(b) != hash {
			return errLegacyEvidence
		}
		dir, err := backup.MkdirAll(filepath.Dir(name))
		if err != nil {
			return err
		}
		dir.Close()
		if err := backup.WriteFileAtomic(name, b, 0600); err != nil {
			return err
		}
	}
	hashes, err := configHashes(backup)
	if err != nil || !equalStringMaps(hashes, tx.Inputs) {
		return errLegacyEvidence
	}
	// Legacy identity files remain opaque and in place. The only legacy state
	// eligible for copying is the verified, sealed cleanup evidence.
	for name, hash := range map[string]string{LegacyReceiptFile: tx.Receipt, LegacyOriginFile: store.SHA256Hex([]byte(tx.Origin))} {
		dst := migrationBackup + "/state/" + name
		b, stamp, err := readEvidence(state, dst)
		if err != nil {
			return errLegacyEvidence
		}
		if stamp == "" && tx.Stage == "backup" {
			b, _, err = readEvidence(state, name)
			if err != nil || store.SHA256Hex(b) != hash {
				return errLegacyEvidence
			}
			d, err := state.MkdirAll(filepath.Dir(dst))
			if err != nil {
				return err
			}
			d.Close()
			if err := state.WriteFileAtomic(dst, b, 0600); err != nil {
				return err
			}
		} else if stamp == "" || store.SHA256Hex(b) != hash {
			return errLegacyEvidence
		}
	}
	return backup.Sync()
}

func originalInputs(root *store.Root, hashes map[string]string) (legacyInventory, error) {
	v := legacyInventory{config: store.DefaultTailscaleConfig(), files: map[string][]byte{}}
	for _, name := range []string{store.TailscaleFile, store.RoutesFile, store.PoolsFile} {
		if hashes[name] == "" {
			continue
		}
		b, stamp, err := readEvidence(root, name)
		if err != nil || stamp == "" || store.SHA256Hex(b) != hashes[name] {
			return v, errLegacyEvidence
		}
		v.files[name] = b
	}
	if b, ok := v.files[store.TailscaleFile]; ok {
		v.configured = true
		if store.DecodeYAML(b, &v.config) != nil || v.config.Validate() != nil {
			return v, errLegacyEvidence
		}
	}
	return v, nil
}

func migrationOutputs(v legacyInventory, o ScanOptions) (map[string][]byte, error) {
	cfg := store.DefaultRingConfig()
	u := v.config.Userspace
	if u.Hostname != "" && store.ValidateDNSLabel(u.Hostname) == nil {
		cfg.Node.Hostname = strings.ToLower(u.Hostname)
	}
	cfg.Node.UDPPort = u.Network.UDPPort
	if o.MagicDNSSuffix != "" {
		cfg.Node.MagicDNSSuffix, _ = store.NormalizeMagicDNSSuffix(o.MagicDNSSuffix)
	}
	g, err := v.config.Gate.Effective()
	if err != nil {
		return nil, errLegacyEvidence
	}
	maxTTL := min(g.MaxTTL, cfg.Inbound.MaxTTL).Truncate(time.Second)
	defaultTTL := min(g.DefaultTTL, cfg.Inbound.DefaultTTL, maxTTL).Truncate(time.Second)
	presets := map[string]store.RingPreset{}
	for name, p := range v.config.Gate.Presets {
		ttl := defaultTTL
		if p.TTL != "" {
			d, err := time.ParseDuration(p.TTL)
			if err != nil {
				return nil, errLegacyEvidence
			}
			ttl = min(d, maxTTL).Truncate(time.Second)
		}
		presets[name] = store.RingPreset{Target: p.Target, Port: p.Port, TTL: ttl, RingSources: store.RingSources{AllowPeers: []string{}, AllowTags: []string{}}}
	}
	// Emit only converted settings. Explicit enabled bits conflict with mode.
	node := map[string]any{"hostname": cfg.Node.Hostname, "udp_port": cfg.Node.UDPPort}
	if cfg.Node.MagicDNSSuffix != "" {
		node["magic_dns_suffix"] = cfg.Node.MagicDNSSuffix
	}
	data, err := yaml.Marshal(map[string]any{"schema_version": "v2", "mode": "stopped", "node": node, "inbound": map[string]any{
		"default_ttl": defaultTTL, "max_ttl": maxTTL, "warn_before": min(g.ExpiringWarnBefore, maxTTL-time.Second).Truncate(time.Second), "presets": presets,
	}})
	if err != nil {
		return nil, err
	}
	next, err := store.DecodeRingConfig(data)
	if err != nil {
		return nil, errLegacyEvidence
	}
	out := map[string][]byte{store.RingConfigFile: data}
	if b, ok := v.files[store.RoutesFile]; ok {
		var f route.File
		if store.DecodeYAML(b, &f) != nil {
			return nil, errLegacyEvidence
		}
		var ports []uint16
		changed := false
		names := map[string]bool{}
		for i, a := range f.Routes {
			if names[a.Name] {
				return nil, errLegacyEvidence
			}
			names[a.Name] = true
			if len(a.Tailscale) > 0 {
				a.Tailscale = nil
				a.Target = store.RingTarget
				changed = true
			}
			if choice, ok := o.CoexistenceRoutes[a.Name]; ok {
				a.Ring = choice
				changed = true
			}
			if a.Validate() != nil {
				return nil, errLegacyEvidence
			}
			if a.Type != route.External {
				ports = append(ports, a.ListenPort)
			}
			f.Routes[i] = a
		}
		if next.ValidateRingTargets(ports...) != nil {
			return nil, errLegacyEvidence
		}
		if changed {
			out[store.RoutesFile], err = yaml.Marshal(f)
			if err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func convertOffline(ctx context.Context, o ScanOptions, cfg, state *store.Root, tx *migrationTransaction, r *MigrationReport) error {
	hashes, err := configHashes(cfg)
	if err != nil {
		return errLegacyEvidence
	}
	initial := tx == nil
	source := cfg
	if initial {
		receipt, ok, err := legacyProof(state)
		if err != nil || !ok {
			return errLegacyEvidence
		}
		origin, err := LegacyReceiptOrigin(state)
		if err != nil {
			return errLegacyEvidence
		}
		names, err := state.ReadDirNames("ring")
		if err != nil {
			return errLegacyEvidence
		}
		for _, name := range names {
			if name != filepath.Base(LegacyReceiptFile) && name != filepath.Base(LegacyOriginFile) {
				return errLegacyEvidence
			}
		}
		v, err := inventoryLegacy(ctx, o.Paths)
		if err != nil || !legacyRetired(ctx, o.Paths, v, receipt) {
			return errLegacyEvidence
		}
		tx = &migrationTransaction{Version: "v1", Stage: "backup", Backup: migrationBackup, Inputs: hashes, Receipt: digestLegacy(receipt), Origin: origin, Snapshots: map[string]string{}, Userspace: v.userspace}
		tx.SealedInputs = map[string]string{}
		for _, name := range []string{store.TailscaleFile, store.RoutesFile, store.PoolsFile} {
			_, stamp, err := readEvidence(cfg, name)
			if err != nil {
				return errLegacyEvidence
			}
			if stamp != "" {
				tx.SealedInputs[name] = stamp
			}
		}
		if err := legacyTree(state, "snapshots", tx.Snapshots, 0); err != nil {
			return errLegacyEvidence
		}
	} else if tx.Stage != "backup" {
		source, err = state.OpenDir(migrationBackup + "/config")
		if err != nil {
			return errLegacyEvidence
		}
		defer source.Close()
	}
	v, err := originalInputs(source, tx.Inputs)
	if err != nil {
		return err
	}
	if !initial {
		present := true
		r.LegacyPresent = &present
		r.conversion(v, o)
		if len(r.Blockers) > 0 {
			return errLegacyEvidence
		}
	}
	out, err := migrationOutputs(v, o)
	if err != nil {
		r.incompatible("conversion")
		return errLegacyEvidence
	}
	targets := outputHashes(out)
	if initial {
		tx.Outputs = targets
		if err := tx.record(state); err != nil {
			return err
		}
	} else if !equalStringMaps(targets, tx.Outputs) {
		r.block("invalid_reference", "", "", "Resume with the original migration choices.")
		return errLegacyEvidence
	}
	// Unreplaced sealed files must retain their original publication,
	// including the inode and change time, even during recovery.
	for name, want := range tx.SealedInputs {
		if hashes[name] == tx.Inputs[name] {
			_, stamp, err := readEvidence(cfg, name)
			if err != nil || stamp != want {
				return errLegacyEvidence
			}
		}
	}
	if err := backupMigration(ctx, cfg, state, *tx); err != nil {
		return err
	}
	if err := verifyMigration(ctx, o.Paths, state, *tx, v, true, r); err != nil {
		return err
	}

	// The stage names the next operation. A crash can leave exactly that
	// operation either applied or unapplied, never an arbitrary mixture.
	stages := []string{"backup", "ring.yaml", "routes.yaml", "retire", "initialize", "commit"}
	index := indexString(stages, tx.Stage)
	expected := cloneStringMap(tx.Inputs)
	for i, name := range []string{store.RingConfigFile, store.RoutesFile, store.TailscaleFile} {
		if index < i+1 {
			break
		}
		if index == i+1 && equalStringMaps(hashes, expected) {
			break
		}
		if name == store.TailscaleFile {
			delete(expected, name)
		} else if hash, ok := targets[name]; ok {
			expected[name] = hash
		}
	}
	if !equalStringMaps(hashes, expected) {
		return errLegacyEvidence
	}
	for i := max(index, 1); i < len(stages); i++ {
		tx.Stage = stages[i]
		if err := tx.record(state); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		switch tx.Stage {
		case store.RingConfigFile, store.RoutesFile:
			if data, ok := out[tx.Stage]; ok && hashes[tx.Stage] != targets[tx.Stage] {
				if err := cfg.WriteFileAtomic(tx.Stage, data, 0600); err != nil {
					return err
				}
			}
		case "retire":
			if hashes[store.TailscaleFile] != "" {
				if err := cfg.RemoveFile(store.TailscaleFile); err != nil {
					return err
				}
			}
		case "initialize":
			if err := initializeMigrationState(state); err != nil {
				return err
			}
		case "commit":
			if err := backupMigration(ctx, cfg, state, *tx); err != nil {
				return err
			}
			expected = cloneStringMap(tx.Inputs)
			for k, v := range targets {
				expected[k] = v
			}
			delete(expected, store.TailscaleFile)
			final, err := configHashes(cfg)
			if err != nil || !equalStringMaps(final, expected) {
				return errLegacyEvidence
			}
			disk, err := store.OpenRingState(state)
			if err != nil {
				return errLegacyEvidence
			}
			defer disk.Close()
			snapshot, err := disk.Snapshot()
			if err != nil || snapshot != (store.RingAuthorizationState{Initialized: true}) {
				return errLegacyEvidence
			}
			if err := verifyMigration(ctx, o.Paths, state, *tx, v, true, r); err != nil {
				return err
			}
			if nodes, err := state.ReadDirNames("ring/node"); err != nil || len(nodes) != 0 {
				return errLegacyEvidence
			}
			sealed, complete, err := readMigration(state)
			if err != nil || complete || sealed == nil || sealed.Checksum != tx.Checksum {
				return errLegacyEvidence
			}
			if err := errors.Join(cfg.Sync(), state.Sync(), ctx.Err()); err != nil {
				return err
			}
			return state.WriteFileAtomic(migrationMarker, []byte(digestLegacy(tx)), 0600)
		}
	}
	return errLegacyEvidence
}

// The receipt already lives under ring/. Moving or rewriting it invalidates
// its publication stamp. Initialize in an isolated sibling and publish only
// the pristine safety records, never overwriting an existing generation.
func initializeMigrationState(state *store.Root) error {
	name := migrationBackup + "/fresh-" + rand.Text()
	stage, err := state.CreateDir(name)
	if err != nil {
		return err
	}
	defer stage.Close()
	disk, err := store.InitializeRingState(stage)
	if err != nil {
		return err
	}
	if err := disk.Close(); err != nil {
		return err
	}
	node, err := state.MkdirAll("ring/node")
	if err != nil {
		return err
	}
	defer node.Close()
	entries, err := node.ReadDirNames(".")
	if err != nil || len(entries) != 0 {
		return errLegacyEvidence
	}
	names, err := stage.ReadDirNames("ring")
	if err != nil {
		return err
	}
	for _, leaf := range names {
		if leaf == "node" {
			continue
		}
		file := "ring/" + leaf
		data, err := stage.ReadFile(file)
		if err != nil {
			return err
		}
		current, stamp, err := readEvidence(state, file)
		if err != nil || stamp != "" && !bytes.Equal(data, current) {
			return errLegacyEvidence
		}
		if stamp == "" {
			if err := state.Rename(name+"/"+file, file); err != nil {
				return err
			}
		} else if err := stage.RemoveFile(file); err != nil {
			return err
		}
	}
	if err := stage.RemoveDir("ring/node"); err != nil {
		return err
	}
	if err := stage.RemoveDir("ring"); err != nil {
		return err
	}
	return state.RemoveDir(name)
}

func verifyMigration(ctx context.Context, p store.Paths, state *store.Root, tx migrationTransaction, old legacyInventory, offline bool, r *MigrationReport) error {
	receipt, ok, err := legacyProof(state)
	if err != nil || !ok || digestLegacy(receipt) != tx.Receipt {
		return errLegacyEvidence
	}
	origin, err := LegacyReceiptOrigin(state)
	if err != nil || origin != tx.Origin {
		return errLegacyEvidence
	}
	before, err := inventoryLegacy(ctx, p)
	if err != nil || before.HomeDigest != receipt.HomeDigest || before.gateExists ||
		before.socket || before.other || before.native || before.userspace && !tx.Userspace ||
		!offline && before.configured {
		if before.pending() {
			r.block("legacy_cleanup_pending", "", "", "Reap pending legacy Gate cleanup.")
		}
		return errLegacyEvidence
	}
	// Reconstruct the identity binding with the ORIGINAL mode/socket. The
	// authorized route replacements must never become a new v0.3 receipt.
	identities := map[string]string{}
	if err := legacyTree(state, "tailscale", identities, 0); err != nil {
		return errLegacyEvidence
	}
	if digestLegacy([]any{identities, old.config.EffectiveMode(), old.config.Userspace.EffectiveIdentityMode(), old.config.Gate.HostSocket}) != receipt.IdentityDigest {
		return errLegacyEvidence
	}
	if offline {
		snapshots := map[string]string{}
		if legacyTree(state, "snapshots", snapshots, 0) != nil || !equalStringMaps(tx.Snapshots, snapshots) ||
			!offlineMigration(p, state) || !receipt.Daemon.Exited(ctx) || receipt.Core != nil && !receipt.Core.Exited(ctx) {
			return errLegacyEvidence
		}
	} else if _, err := os.Lstat(filepath.Join(p.StateDir, LegacyMaintenanceFile)); !errors.Is(err, fs.ErrNotExist) {
		return errLegacyEvidence
	}
	r.Scopes = []LegacyScope{}
	if old.host() {
		gate, err := old.config.Gate.Effective()
		if err != nil {
			return errLegacyEvidence
		}
		check := newReport()
		check.auditScope(ctx, old, "host", "host-1", gate.HostSocket, true, receipt)
		r.Scopes = check.Scopes
		if len(check.Blockers) > 0 {
			r.Blockers = check.Blockers
			r.ManualActions = check.ManualActions
			return errLegacyEvidence
		}
	}
	if tx.Userspace {
		r.Scopes = append(r.Scopes, LegacyScope{Alias: "userspace-1", Kind: "userspace", Status: "clean"})
	}
	after, err := inventoryLegacy(ctx, p)
	if err != nil || before.LegacyBindings != after.LegacyBindings || after.socket || after.native || after.other || after.gateExists || before.userspace != after.userspace {
		return errLegacyEvidence
	}
	again, ok, err := legacyProof(state)
	if err != nil || !ok || digestLegacy(again) != tx.Receipt {
		return errLegacyEvidence
	}
	now := time.Now().UTC()
	r.VerifiedAt = &now
	return ctx.Err()
}

func scanCommitted(ctx context.Context, o ScanOptions, state *store.Root, tx migrationTransaction) (MigrationReport, error) {
	r := newReport()
	r.committed = true
	present := true
	r.LegacyPresent = &present
	root, err := state.OpenDir(migrationBackup + "/config")
	if err != nil {
		r.unverified("")
		return r, ctx.Err()
	}
	defer root.Close()
	old, err := originalInputs(root, tx.Inputs)
	if err != nil || verifyMigration(ctx, o.Paths, state, tx, old, false, &r) != nil {
		if len(r.Blockers) == 0 {
			r.unverified("")
		}
		return r, ctx.Err()
	}
	v, err := inventoryLegacy(ctx, o.Paths)
	if err != nil || v.configured {
		r.unverified("")
		return r, ctx.Err()
	}
	// The published route list can now evolve independently. An explicit
	// replay still has to identify exactly the original conversion.
	r.conversion(v, ScanOptions{})
	if len(o.CoexistenceRoutes) > 0 || o.MagicDNSSuffix != "" {
		r.conversion(old, o)
		if len(r.Blockers) == 0 {
			out, err := migrationOutputs(old, o)
			if err != nil || !equalStringMaps(outputHashes(out), tx.Outputs) {
				r.block("invalid_reference", "", "", "The committed conversion used different migration choices.")
			}
		}
	}
	if !retainedSnapshotsSafe(state, tx) {
		r.unverified("")
	}
	again, complete, err := readMigration(state)
	if err != nil || !complete || digestLegacy(again) != digestLegacy(tx) {
		r.unverified("")
	}
	r.Ready = len(r.Blockers) == 0
	return r, ctx.Err()
}

func outputHashes(out map[string][]byte) map[string]string {
	hashes := make(map[string]string, len(out))
	for name, data := range out {
		hashes[name] = store.SHA256Hex(data)
	}
	return hashes
}

// Old snapshots can remain in history for diagnosis. New or replaced files
// must not reintroduce the retired routes or native identities.
func retainedSnapshotsSafe(state *store.Root, tx migrationTransaction) bool {
	names, err := state.ReadDirNames("snapshots")
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err != nil {
		return false
	}
	for _, id := range names {
		if strings.HasPrefix(id, ".") {
			continue
		}
		for _, leaf := range []string{"mihomo.yaml", "manifest.json"} {
			path := filepath.Join("snapshots", id, leaf)
			var st unix.Stat_t
			if unix.Fstatat(state.FD(), path, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
				return false
			}
			if tx.Snapshots[path] == legacyStamp(st) {
				continue
			}
			data, stamp, err := readEvidence(state, path)
			if err != nil || stamp == "" {
				return false
			}
			if leaf == "mihomo.yaml" {
				if legacy, err := LegacySnapshotYAML(data); err != nil || legacy {
					return false
				}
			} else {
				var manifest store.RuntimeSnapshot
				if json.Unmarshal(data, &manifest) != nil || len(manifest.TailscaleOutbounds) != 0 {
					return false
				}
			}
		}
	}
	return true
}
