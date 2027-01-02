package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

const (
	configLockFile    = ".config.lock"
	subRetireLockFile = ".sub-retire.lock"
	daemonLockFile    = ".daemon.lock"
	configTxFile      = ".config-tx.json"
	stateOwnerFile    = ".state-owner.json"
	RoutesFile        = "routes.yaml"
	removeRouteOp     = "remove_route_clear_default"
	ownerPending      = "pending"
	ownerCommitted    = "committed"
)

type stateOwner struct {
	StateDir string `json:"state_dir"`
	Status   string `json:"status"`
}

type configTx struct {
	Op    string `json:"op"`
	Route string `json:"route"`
}

// DaemonLock holds the state directory and the exclusive daemon flock.
type DaemonLock struct {
	paths Paths
	root  *Root
	file  *os.File
}

// beforeDaemonFlock is a test hook invoked after opening .daemon.lock and
// before taking the exclusive flock.
var beforeDaemonFlock func(*Root)

// LockDaemon verifies any existing binding without creating files, then opens
// the state directory and takes the daemon lock. Call before runtimeMu and
// LockConfig. A running daemon's lock is reported without blocking.
func (p Paths) LockDaemon() (*DaemonLock, error) {
	if err := p.PrecheckStateOwner(); err != nil {
		return nil, err
	}
	root, err := OpenRoot(p.StateDir, true)
	if err != nil {
		return nil, err
	}
	file, err := root.OpenFile(daemonLockFile, os.O_CREATE|os.O_RDWR)
	if err != nil {
		root.Close()
		return nil, err
	}
	if beforeDaemonFlock != nil {
		beforeDaemonFlock(root)
	}
	if err := flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		file.Close()
		root.Close()
		return nil, fmt.Errorf("lock %s: %w", daemonLockFile, err)
	}
	if err := verifyLockedDaemonFile(root, file); err != nil {
		file.Close()
		root.Close()
		return nil, err
	}
	return &DaemonLock{paths: p, root: root, file: file}, nil
}

func verifyLockedDaemonFile(root *Root, file *os.File) error {
	fd := int(file.Fd())
	var st, entry unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return pathError("stat file", daemonLockFile, err)
	}
	if err := unix.Fstatat(root.FD(), daemonLockFile, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return pathError("stat directory entry", daemonLockFile, err)
	}
	if st.Uid != uint32(os.Geteuid()) || uint32(st.Mode) != unix.S_IFREG|uint32(PrivateFileMode) ||
		st.Nlink != 1 || st.Dev != entry.Dev || st.Ino != entry.Ino {
		return invalidf("managed file %q failed post-lock verification", daemonLockFile)
	}
	return nil
}

func (l *DaemonLock) Root() *Root { return l.root }

func (l *DaemonLock) Close() error {
	if l.file == nil {
		return nil
	}
	err := errors.Join(l.file.Close(), l.root.Close())
	l.file, l.root = nil, nil
	return err
}

// ConfigLock owns a flock and its pinned config directory. For .config.lock,
// it holds a consistent desired-state view. The lock order is daemon lock,
// runtimeMu, config lock, then probeBudgetMu.
type ConfigLock struct {
	paths      Paths
	root       *Root
	file       *os.File
	exclusive  bool
	diagnostic bool
	intent     *configTx
}

// LockConfig takes a shared read-only lock or an exclusive writer lock.
// Exclusive acquisition replays a pending cross-file intent before returning.
func (p Paths) LockConfig(exclusive bool) (*ConfigLock, error) {
	return p.LockConfigContext(context.Background(), exclusive)
}

// LockConfigContext bounds the wait for a config flock without changing
// ownership, recovery, or release semantics.
func (p Paths) LockConfigContext(ctx context.Context, exclusive bool) (*ConfigLock, error) {
	lock, err := p.lockConfig(ctx, exclusive)
	if err != nil {
		return nil, err
	}
	if lock.Exclusive() && lock.intent != nil {
		if err := lock.replay(*lock.intent, false); err != nil {
			lock.Close()
			return nil, err
		}
	}
	return lock, nil
}

// lockConfig observes pending edits before the caller decides whether to replay them.
func (p Paths) lockConfig(ctx context.Context, exclusive bool) (*ConfigLock, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if exclusive {
		if err := p.PrecheckStateOwner(); err != nil {
			return nil, err
		}
	}
	root, err := openOptionalRoot(p.ConfigDir, exclusive)
	if err != nil {
		return nil, err
	}
	return (&ConfigLock{paths: p, root: root, exclusive: exclusive}).acquire(ctx)
}

// LockConfigReadOnly takes the same shared flock and observes the same pending
// intent as LockConfigContext. It permits owner-only read-only directories and
// rejects unsafe inputs without replaying an intent or repairing permissions.
func (p Paths) LockConfigReadOnly(ctx context.Context) (*ConfigLock, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := OpenDiagnosticRoot(p.ConfigDir)
	if err != nil {
		return nil, err
	}
	return (&ConfigLock{paths: p, root: root, diagnostic: true}).acquire(ctx)
}

func (l *ConfigLock) acquire(ctx context.Context) (*ConfigLock, error) {
	if err := l.prepare(ctx); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// LockSubRetireContext takes a shared or exclusive subscription retirement flock.
// .sub-retire.lock is a leaf lock ordered below .config.lock in sub.Manager.Remove
// and below outageCommitMu -> SQLite writerDB in daemon CommitOutageRound.
// A holder must never acquire .config.lock, runtimeMu, probeBudgetMu,
// outageCommitMu, journalImportMu, or roPublishMu, or start a SQLite transaction.
func (p Paths) LockSubRetireContext(ctx context.Context, exclusive bool) (*ConfigLock, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := OpenRoot(p.ConfigDir, true)
	if err != nil {
		return nil, err
	}
	file, err := root.OpenFile(subRetireLockFile, os.O_CREATE|os.O_RDWR)
	if err != nil {
		root.Close()
		return nil, err
	}
	lock := &ConfigLock{paths: p, root: root, file: file, exclusive: exclusive}
	mode := unix.LOCK_SH
	if exclusive {
		mode = unix.LOCK_EX
	}
	if err := flockContext(ctx, int(file.Fd()), mode); err != nil {
		lock.Close()
		return nil, fmt.Errorf("lock %s: %w", subRetireLockFile, err)
	}
	return lock, nil
}

func (l *ConfigLock) prepare(ctx context.Context) error {
	if l.root != nil {
		if err := l.acquireFlock(ctx); err != nil {
			return err
		}
	}
	if err := l.VerifyStateOwnerReadOnly(); err != nil {
		return err
	}
	var tx configTx
	err := l.root.ReadJSON(configTxFile, &tx)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if tx.Op != removeRouteOp || ValidateRouteName(tx.Route) != nil {
		return invalidf("invalid configuration transaction intent")
	}
	l.intent = &tx
	return nil
}

func (l *ConfigLock) acquireFlock(ctx context.Context) error {
	mode := unix.LOCK_SH
	if l.exclusive {
		mode = unix.LOCK_EX
	}
	file, err := l.root.OpenFile(configLockFile, os.O_RDONLY)
	if errors.Is(err, fs.ErrNotExist) {
		// Coordinate first lock-file creation via the directory FD. A
		// reader of a manually populated config needs no filesystem writes.
		if err := flockContext(ctx, l.root.fd(), mode); err != nil {
			return err
		}
		file, err = l.root.OpenFile(configLockFile, os.O_RDONLY)
		if errors.Is(err, fs.ErrNotExist) {
			if !l.exclusive {
				return nil // Hold the directory's shared flock until Close.
			}
			file, err = l.root.OpenFile(configLockFile, os.O_CREATE|os.O_EXCL|os.O_RDWR)
		}
		if err == nil {
			if unlockErr := flock(l.root.fd(), unix.LOCK_UN); unlockErr != nil {
				file.Close()
				return unlockErr
			}
		}
	}
	if err != nil {
		return err
	}
	if err := flockContext(ctx, int(file.Fd()), mode); err != nil {
		file.Close()
		return fmt.Errorf("lock %s: %w", configLockFile, err)
	}
	l.file = file
	return nil
}

func flockContext(ctx context.Context, fd, mode int) error {
	if ctx.Done() == nil {
		return flock(fd, mode)
	}
	for ctx.Err() == nil {
		err := flock(fd, mode|unix.LOCK_NB)
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return err
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
	return ctx.Err()
}

func flock(fd, mode int) error {
	for {
		err := unix.Flock(fd, mode)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// Root returns the pinned config directory, or nil for an absent read-only view.
func (l *ConfigLock) Root() *Root { return l.root }

func (l *ConfigLock) Exclusive() bool { return l != nil && l.exclusive && l.file != nil }

func (l *ConfigLock) Close() error {
	var err error
	if l.file != nil {
		err = l.file.Close()
		l.file = nil
	}
	if l.root != nil {
		err = errors.Join(err, l.root.Close())
		l.root = nil
	}
	return err
}

func openOptionalRoot(dir string, create bool) (*Root, error) {
	root, err := OpenRoot(dir, create)
	if !create && errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return root, err
}

// PrecheckStateOwner checks both directions without creating files. The
// binding checks are repeated under the locks.
func (p Paths) PrecheckStateOwner() error {
	config, err := openOptionalRoot(p.ConfigDir, false)
	if err != nil {
		return err
	}
	if config != nil {
		defer config.Close()
	}
	return verifyStateOwner(p, config, false)
}

func (l *ConfigLock) VerifyStateOwnerReadOnly() error {
	return verifyStateOwner(l.paths, l.root, l.diagnostic)
}

func openBindingRoot(dir string, diagnostic bool) (*Root, error) {
	if diagnostic {
		return OpenDiagnosticRoot(dir)
	}
	return openOptionalRoot(dir, false)
}

func verifyStateOwner(p Paths, config *Root, diagnostic bool) error {
	if _, err := readStateOwner(p, config); err != nil {
		return err
	}
	state, err := openBindingRoot(p.StateDir, diagnostic)
	if err != nil {
		return err
	}
	if state != nil {
		defer state.Close()
	}
	_, err = ReadRuntimeState(state, p.ConfigDir)
	return err
}

// readStateOwner returns the local owner. An orphaned unilateral pending
// record from a different XDG state directory is treated as unbound.
func readStateOwner(p Paths, root *Root) (stateOwner, error) {
	var owner stateOwner
	err := root.ReadJSON(stateOwnerFile, &owner)
	if errors.Is(err, fs.ErrNotExist) {
		return stateOwner{}, nil
	}
	if err != nil {
		return stateOwner{}, fmt.Errorf("%w: %w", ErrValidation, err)
	}
	if !filepath.IsAbs(owner.StateDir) || filepath.Clean(owner.StateDir) != owner.StateDir ||
		(owner.Status != ownerPending && owner.Status != ownerCommitted) {
		return stateOwner{}, invalidf("invalid state-owner binding")
	}
	if owner.StateDir == p.StateDir {
		return owner, nil
	}
	if p.Root != "" || owner.Status == ownerCommitted {
		return stateOwner{}, invalidf("config directory belongs to a different state directory")
	}
	other, err := openBindingRoot(owner.StateDir, root.diagnostic)
	if err != nil {
		return stateOwner{}, fmt.Errorf("%w: inspect pending state owner: %w", ErrValidation, err)
	}
	if other != nil {
		defer other.Close()
	}
	state, _, err := readRuntimeState(other)
	if err != nil {
		return stateOwner{}, fmt.Errorf("%w: inspect pending state owner: %w", ErrValidation, err)
	}
	if state.ConfigDir == p.ConfigDir {
		return stateOwner{}, invalidf("pending state owner already points back to this config directory")
	}
	return stateOwner{}, nil
}

// CommitStateOwner completes the daemon's two-phase config/state binding.
// The caller holds the matching daemon lock and exclusive config lock.
func (l *ConfigLock) CommitStateOwner(daemon *DaemonLock) error {
	if !l.Exclusive() || daemon == nil || daemon.file == nil || daemon.paths != l.paths {
		return invalidf("binding requires the matching daemon and exclusive config locks")
	}
	owner, err := readStateOwner(l.paths, l.root)
	if err != nil {
		return err
	}
	state, original, err := readRuntimeState(daemon.root)
	if err != nil {
		return err
	}
	if err := state.ValidateConfigDir(l.paths.ConfigDir); err != nil {
		return err
	}

	// Step A. Reconfirm a visible pending record before making the state
	// commit point durable. It may be from an interrupted directory sync.
	if owner.Status == "" {
		owner = stateOwner{StateDir: l.paths.StateDir, Status: ownerPending}
		if err := l.root.WriteJSONAtomic(stateOwnerFile, owner); err != nil {
			return err
		}
	} else if err := l.root.Sync(); err != nil {
		return err
	}
	// Step B is the commit point. Preserve all existing fields when filling
	// config_dir, including fields unknown to this version of Hoopa.
	if state.ConfigDir == "" {
		if err := writeBoundState(daemon.root, state, original, l.paths.ConfigDir); err != nil {
			return err
		}
	} else if err := syncExistingState(daemon.root); err != nil {
		return err
	}

	// Step C. An already committed record can also repair a missing forward
	// binding without ever weakening the existing reverse binding.
	if owner.Status == ownerCommitted {
		return nil
	}
	owner.Status = ownerCommitted
	return l.root.WriteJSONAtomic(stateOwnerFile, owner)
}

func writeBoundState(root *Root, state RuntimeState, original []byte, configDir string) error {
	if original == nil {
		state.ConfigDir = configDir
		return root.WriteJSONAtomic(RuntimeStateFile, state)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(original, &fields); err != nil {
		return err
	}
	encoded, err := json.Marshal(configDir)
	if err != nil {
		return err
	}
	fields["config_dir"] = encoded
	return root.WriteJSONAtomic(RuntimeStateFile, fields)
}

func syncExistingState(root *Root) error {
	file, err := root.OpenFile(RuntimeStateFile, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := file.Sync(); err != nil {
		return err
	}
	return root.Sync()
}

func (l *ConfigLock) LoadConfig() (Config, error) {
	return l.LoadConfigWithDaemonListen("")
}

// LoadConfigWithDaemonListen reads config with pending route removals applied.
func (l *ConfigLock) LoadConfigWithDaemonListen(override string) (Config, error) {
	cfg, _, err := l.LoadConfigBytes(override)
	return cfg, err
}

// LoadConfigBytes returns the journal-aware config and the exact file bytes
// used to decode it. The bytes are nil when config.yaml is absent.
func (l *ConfigLock) LoadConfigBytes(override string) (Config, []byte, error) {
	cfg, data, err := loadConfigBytes(l.root, override)
	if l.intent != nil && cfg.DefaultRoute == l.intent.Route {
		cfg.DefaultRoute = ""
	}
	return cfg, data, err
}

func (l *ConfigLock) ReadRoutes() ([]byte, error) {
	if l.intent == nil {
		return l.root.ReadFile(RoutesFile)
	}
	data, _, err := routesWithout(l.root, l.intent.Route)
	return data, err
}

func (l *ConfigLock) ReadPools() ([]byte, error) {
	return l.root.ReadFile(PoolsFile)
}

func (l *ConfigLock) ReadTailscale() ([]byte, error) {
	return l.root.ReadFile(TailscaleFile)
}

// RemoveRouteClearDefault journals the paired desired-state edit before
// changing either file. On interruption a later exclusive lock can replay it.
func (l *ConfigLock) RemoveRouteClearDefault(name string) error {
	if !l.Exclusive() {
		return invalidf("removing a route and its default requires an exclusive config lock")
	}
	if err := ValidateRouteName(name); err != nil {
		return err
	}
	if l.intent != nil {
		if err := l.replay(*l.intent, false); err != nil {
			return err
		}
	}
	return l.replay(configTx{Op: removeRouteOp, Route: name}, true)
}

func (l *ConfigLock) replay(tx configTx, begin bool) error {
	cfg, err := LoadConfig(l.root)
	if err != nil {
		return err
	}
	routes, changed, err := routesWithout(l.root, tx.Route)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	clearDefault := cfg.DefaultRoute == tx.Route
	if begin {
		if !changed && !clearDefault {
			return nil
		}
		if err := l.root.WriteJSONAtomic(configTxFile, tx); err != nil {
			var unconfirmed *ErrDirSyncUnconfirmed
			if errors.As(err, &unconfirmed) {
				l.intent = &tx
			}
			return err
		}
		l.intent = &tx
	} else if err := l.root.Sync(); err != nil {
		// A previous rename may be visible after an unconfirmed dir sync.
		return err
	}
	if changed {
		if err := l.root.WriteFileAtomic(RoutesFile, routes, PrivateFileMode); err != nil {
			return err
		}
	}
	if clearDefault {
		cfg.DefaultRoute = ""
		if err := WriteConfig(l.root, cfg); err != nil {
			return err
		}
	}
	if err := l.root.RemoveFile(configTxFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	l.intent = nil
	return nil
}

func routesWithout(root *Root, name string) ([]byte, bool, error) {
	data, err := root.ReadFile(RoutesFile)
	if err != nil {
		return nil, false, err
	}
	var schema struct {
		SchemaVersion string             `yaml:"schema_version"`
		Routes        []RouteDeclaration `yaml:"routes"`
	}
	if err := DecodeYAML(data, &schema); err != nil {
		return nil, false, err
	}
	if schema.SchemaVersion != SchemaVersion || schema.Routes == nil {
		return nil, false, invalidf("routes.yaml must contain a v1 route list")
	}
	// Decode the validated entries as maps so replay preserves route fields and
	// expands aliases even if their anchors belonged to the removed route.
	var doc struct {
		SchemaVersion string           `yaml:"schema_version"`
		Routes        []map[string]any `yaml:"routes"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, false, invalidf("routes.yaml must contain route mappings")
	}
	count := len(doc.Routes)
	kept := doc.Routes[:0]
	for _, route := range doc.Routes {
		routeName, _ := route["name"].(string)
		if routeName != name {
			kept = append(kept, route)
		}
	}
	doc.Routes = kept
	if count == len(doc.Routes) {
		return data, false, nil
	}
	data, err = yaml.Marshal(doc)
	return data, true, err
}
