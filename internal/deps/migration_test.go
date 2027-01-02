package deps

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/buildinfo"
	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func TestDepsRingOfflineMigration(t *testing.T) {
	old, archive := ringFixture(t, legacyRingVersion, "legacy")
	current, file := ringFixture(t, buildinfo.Version, "")
	cli, runner := buildFixtureCLI(t, old), buildFixtureCLI(t, current)
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(name)
		must(t, err)
		return data
	}
	digest := store.SHA256Hex(read(cli))
	p := workspace(t)
	command := func(bin string, code int, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), bin, append([]string{"--home", p.Root, "--json", "deps", args[0], "hoopa-ring"}, args[1:]...)...)
		data, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != code || !json.Valid(data) ||
			bytes.Contains(data, []byte(p.Root)) || bytes.Contains(data, []byte(cli)) || bytes.Contains(data, []byte(digest)) {
			t.Fatalf("%s exit %d wanted, got %v %s", args[0], code, err, data)
		}
	}
	command(cli, 0, "install", "--file", archive)
	command(runner, 3, "check", "--offline", "--strict")
	command(runner, 3, "upgrade", "--file", file)
	dir := binselect.Dir(p, binselect.RingTool)
	selection := filepath.Join(dir, "selected.json")
	original := []byte("{ \"previous\": \"0.2.1\", \"current\": \"0.2.2\" }\n")
	must(t, os.WriteFile(selection, original, 0600))
	state, err := store.OpenRoot(p.StateDir, false)
	must(t, err)
	defer state.Close()
	auth, err := store.InitializeRingState(state)
	must(t, err)
	stop := store.RingStop{Active: true, Reason: "synthetic", RecordedAt: time.Unix(1, 0).UTC()}
	must(t, auth.SetManualStop(stop))
	must(t, auth.Close())
	config, err := store.OpenRoot(p.ConfigDir, true)
	must(t, err)
	defer config.Close()
	tcp := []byte("schema_version: v2\ninbound:\n  presets:\n    db: {target: '127.0.0.1:22', port: 2222, allow_peers: [peer]}\n")
	must(t, config.WriteFileAtomic(store.RingConfigFile, tcp, 0600))
	must(t, state.WriteFileAtomic("ring/node/untouched", []byte("identity-sentinel"), 0600))
	m := ringMigration{RingMigration: RingMigration{To: buildinfo.Version, File: file, CLI: cli, OldCLISHA256: digest}, paths: p, current: current, runner: runner}
	refuse := func(reason string) {
		t.Helper()
		if _, err := m.run(t.Context()); err == nil {
			t.Fatalf("accepted %s", reason)
		}
	}
	m.OldCLISHA256 = ""
	refuse("missing history digest")
	m.OldCLISHA256 = strings.Repeat("0", 64)
	refuse("wrong history digest")
	m.OldCLISHA256 = digest
	m.File = ""
	refuse("implicit download")
	m.File = file
	currentCLI := m.CLI
	m.CLI = filepath.Join(t.TempDir(), "hoopa")
	must(t, os.Symlink(currentCLI, m.CLI))
	refuse("CLI symlink")
	m.CLI = currentCLI
	oldReceipt := filepath.Join(dir, legacyRingVersion, "installed.json")
	receipt := read(oldReceipt)
	forged := bytes.Replace(receipt, []byte(old.ArchiveSHA256), []byte(current.ArchiveSHA256), 1)
	must(t, os.WriteFile(oldReceipt, forged, 0600))
	refuse("historical receipt without original pins")
	must(t, os.WriteFile(oldReceipt, receipt, 0600))
	daemon, err := p.LockDaemon()
	must(t, err)
	refuse("running daemon")
	must(t, daemon.Close())
	for _, name := range []string{"ring/node/identity.lock", "ring/node/.identity.lock"} {
		lock, err := state.OpenFile(name, os.O_CREATE|os.O_RDWR)
		must(t, err)
		must(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX))
		refuse("surviving plugin")
		must(t, lock.Close())
	}
	if !bytes.Equal(read(selection), original) || store.SHA256Hex(read(cli)) != digest {
		t.Fatal("failed preflight changed the pair")
	}
	interrupt := func(point string) {
		t.Helper()
		lost := errors.New("simulated interruption")
		m.checkpoint = func(step string) error {
			if step == point {
				return lost
			}
			return nil
		}
		_, err := m.run(t.Context())
		if !errors.Is(err, lost) {
			t.Fatalf("did not reach %s on switch to %s: %v", point, m.To, err)
		}
		m.checkpoint = nil
		if point != "verified" {
			if d, err := p.LockDaemon(); err == nil {
				d.Close()
				t.Fatalf("daemon started after %s", point)
			}
		}
	}
	finish := func() RingMigrationResult {
		t.Helper()
		out, err := m.run(t.Context())
		if err != nil || out.Phase != "reverified" || out.Version != m.To {
			t.Fatalf("resume: %+v %v", out, err)
		}
		guard, err := p.LockDaemon()
		must(t, err)
		must(t, guard.Close())
		command(cli, 0, "check", "--offline", "--strict")
		return out
	}
	for _, phase := range []string{"verified", "stopped", "staged", "selection", "switched", "reverified"} {
		interrupt(phase)
	}
	record := filepath.Join(dir, migrationJournal)
	saved := read(record)
	if bytes.Contains(saved, []byte("identity-sentinel")) {
		t.Fatal("copied identity state")
	}
	must(t, os.WriteFile(record, []byte("{}"), 0600))
	refuse("corrupt recovery record")
	if d, err := p.LockDaemon(); err == nil {
		d.Close()
		t.Fatal("lost startup barrier with corrupt migration journal")
	}
	must(t, os.WriteFile(record, saved, 0600))
	if finish().Lockdown {
		t.Fatal("first upgrade manufactured a lockdown")
	}
	// These restrictions postdate the recovery point and must survive it.
	auth, err = store.OpenRingState(state)
	must(t, err)
	inbound := store.RingStop{Active: true, Reason: "newer stop", RecordedAt: time.Unix(3, 0).UTC()}
	must(t, auth.SetCapabilityStop("inbound", inbound))
	generation, err := auth.NextAuthGeneration()
	must(t, err)
	must(t, auth.Close())
	service := []byte("schema_version: v2\ninbound:\n  services:\n    web: {protocol: https, port: 443, target: '127.0.0.1:3000', allow_peers: [peer]}\n")
	must(t, config.WriteFileAtomic(store.RingConfigFile, service, 0600))
	m.To, m.File = legacyRingVersion, ""
	services := store.RingServiceState{Version: 1, Revision: 1, Approvals: map[string]store.RingApproval{
		"web": {Revision: 1, ID: strings.Repeat("a", 32), PolicyDigest: digest, IdentityDigest: digest, TargetProof: digest, Paused: true, Resume: "manual"},
	}}
	must(t, store.SaveRingServices(state, services))
	refuse("paused but approved service")
	services.Revision++
	services.Approvals["web"] = store.RingApproval{Revision: services.Revision}
	must(t, store.SaveRingServices(state, services))
	serviceFile := filepath.Join(p.RingStateDir(), "services.json")
	disabled := read(serviceFile)
	services.Pending, services.StoppedAt = "services", time.Unix(2, 0).UTC()
	must(t, store.SaveRingServices(state, services))
	refuse("pending stop")
	must(t, os.WriteFile(serviceFile, disabled, 0600))
	must(t, os.Chmod(serviceFile, 0644))
	refuse("uncertain service permissions")
	must(t, os.Chmod(serviceFile, 0600))
	legacyImage := filepath.Join(dir, legacyRingVersion, binselect.RingTool)
	oldBytes := read(legacyImage)
	must(t, os.WriteFile(legacyImage, []byte("untrusted"), 0700))
	refuse("changed old plugin")
	must(t, os.WriteFile(legacyImage, oldBytes, 0700))
	for _, phase := range []string{"staged", "configuration", "selection", "switched"} {
		interrupt(phase)
	}
	if !finish().Lockdown || !bytes.Equal(read(selection), original) || !bytes.Equal(read(p.RingConfigPath()), tcp) || store.SHA256Hex(read(cli)) != digest {
		t.Fatal("rollback did not restore exact pair and compatible TCP declaration under lockdown")
	}
	command(runner, 3, "check", "--offline", "--strict")
	command(runner, 0, "migrate", "--to", buildinfo.Version, "--file", file, "--old-cli-sha256", digest, "--cli", cli)
	command(cli, 0, "check", "--offline", "--strict")
	if !bytes.Equal(disabled, read(filepath.Join(p.RingStateDir(), "services.json"))) ||
		string(read(filepath.Join(p.RingIdentityDir(), "untouched"))) != "identity-sentinel" {
		t.Fatal("re-upgrade changed disabled service or identity")
	}
	auth, err = store.OpenRingState(state)
	must(t, err)
	defer auth.Close()
	s, err := auth.Snapshot()
	must(t, err)
	if !s.Lockdown.Active || s.ManualStop != stop || s.PerCapabilityStops.Inbound != inbound || s.AuthGeneration < generation {
		t.Fatal("rollback or re-upgrade removed a current restriction")
	}
	must(t, auth.Close())

	// A previously verified old pair is also a recovery target if the
	// upgrade cannot finish after selection but before CLI replacement.
	finish()
	m.To, m.File = buildinfo.Version, file
	interrupt("selection")
	m.To, m.File = legacyRingVersion, ""
	backup := filepath.Join(dir, legacyBackup)
	must(t, os.Rename(backup, backup+".unavailable"))
	refuse("missing original executable")
	must(t, os.Rename(backup+".unavailable", backup))
	if !finish().Lockdown || !bytes.Equal(read(selection), original) {
		t.Fatal("interrupted upgrade did not recover the old pair")
	}
}

func TestPairMigrationResumeAfterRenameBeforeSync(t *testing.T) {
	old, archive := ringFixture(t, legacyRingVersion, "legacy")
	current, file := ringFixture(t, buildinfo.Version, "")
	oldCLI, runner := buildFixtureCLI(t, old), buildFixtureCLI(t, current)
	read := func(t *testing.T, name string) []byte {
		t.Helper()
		data, err := os.ReadFile(name)
		must(t, err)
		return data
	}
	oldBytes, newBytes := read(t, oldCLI), read(t, runner)
	newSelection, err := store.CanonicalJSON(binselect.Selection{Current: buildinfo.Version, Previous: legacyRingVersion})
	must(t, err)
	compatible := []byte("schema_version: v2\ninbound:\n  presets:\n    db: {target: '127.0.0.1:22', port: 2222, allow_peers: [peer]}\n")
	service := []byte("schema_version: v2\ninbound:\n  services:\n    web: {protocol: https, port: 443, target: '127.0.0.1:3000', allow_peers: [peer]}\n")
	for _, tc := range []struct {
		name, target string
		rollback     bool
		removeConfig bool
	}{
		{name: "upgrade/CLI", target: "cli"},
		{name: "upgrade/selection", target: "selection"},
		{name: "upgrade/unchanged-configuration", target: "configuration"},
		{name: "rollback/CLI", target: "cli", rollback: true},
		{name: "rollback/selection", target: "selection", rollback: true},
		{name: "rollback/configuration", target: "configuration", rollback: true},
		{name: "rollback/configuration-removal", target: "configuration", rollback: true, removeConfig: true},
		{name: "upgrade/barrier-removal", target: "barrier"},
		{name: "rollback/barrier-removal", target: "barrier", rollback: true, removeConfig: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := workspace(t)
			cli := filepath.Join(t.TempDir(), "hoopa")
			must(t, os.WriteFile(cli, oldBytes, 0700))
			cli, err := filepath.EvalSymlinks(cli)
			must(t, err)
			cmd := exec.CommandContext(t.Context(), cli, "--home", p.Root, "deps", "install", "hoopa-ring", "--file", archive)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("install legacy companion: %v: %s", err, output)
			}
			rootPath := binselect.Dir(p, binselect.RingTool)
			selection := filepath.Join(rootPath, "selected.json")
			oldSelection := read(t, selection)
			config, err := store.OpenRoot(p.ConfigDir, true)
			must(t, err)
			defer config.Close()
			if !tc.removeConfig {
				must(t, config.WriteFileAtomic(store.RingConfigFile, compatible, 0600))
			}
			m := ringMigration{
				RingMigration: RingMigration{To: buildinfo.Version, File: file, CLI: cli, OldCLISHA256: store.SHA256Hex(oldBytes)},
				paths:         p, current: current, runner: runner,
			}
			if tc.target == "barrier" {
				state, err := store.OpenRoot(p.StateDir, false)
				must(t, err)
				defer state.Close()
				auth, err := store.InitializeRingState(state)
				must(t, err)
				must(t, auth.SetManualStop(store.RingStop{Active: true, Reason: "synthetic", RecordedAt: time.Unix(1, 0).UTC()}))
				must(t, auth.Close())
				must(t, state.WriteFileAtomic("ring/node/untouched", []byte("identity-sentinel"), 0600))
			}
			wantCLI, wantSelection := newBytes, newSelection
			if tc.rollback {
				_, err := m.run(t.Context())
				must(t, err)
				must(t, config.WriteFileAtomic(store.RingConfigFile, service, 0600))
				m.To, m.File = legacyRingVersion, ""
				wantCLI, wantSelection = oldBytes, oldSelection
			}
			if tc.target == "barrier" {
				revision, wantConfig := current.Revision, compatible
				if tc.rollback {
					revision, wantConfig = old.Revision, nil
				}
				testPairAfterBarrierRemoval(t, m, revision, wantCLI, wantSelection, wantConfig, service)
				return
			}
			target, want := cli, wantCLI
			switch tc.target {
			case "selection":
				target, want = selection, wantSelection
			case "configuration":
				target, want = p.RingConfigPath(), compatible
				if tc.removeConfig {
					want = nil
				}
			}
			before, err := os.Stat(target)
			must(t, err)
			var parent unix.Stat_t
			must(t, unix.Stat(filepath.Dir(target), &parent))
			var switched os.FileInfo
			expectRename := tc.target != "configuration" || tc.rollback
			var failed, synced int
			fail := true
			lost := errors.New("simulated loss at first directory sync after rename or unlink")
			m.syncDirHook = func(fd int) error {
				var held unix.Stat_t
				must(t, unix.Fstat(fd, &held))
				if held.Dev != parent.Dev || held.Ino != parent.Ino {
					return unix.Fsync(fd)
				}
				after, err := os.Stat(target)
				if want == nil {
					if !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("configuration still present at directory sync: %v", err)
					}
				} else {
					must(t, err)
					renamed := !os.SameFile(before, after)
					if renamed != expectRename || !bytes.Equal(read(t, target), want) {
						t.Fatal("unexpected target inode or contents at directory sync")
					}
					if switched != nil && !os.SameFile(switched, after) {
						t.Fatal("resume replaced the already switched file")
					}
					switched = after
				}
				if fail {
					failed++
					return lost
				}
				if err := unix.Fsync(fd); err != nil {
					return err
				}
				synced++
				return nil
			}
			root, err := store.OpenRoot(rootPath, false)
			must(t, err)
			defer root.Close()
			marker := filepath.Join(p.StateDir, migrationBarrier)
			for attempt := 1; attempt <= 2; attempt++ {
				out, err := m.run(t.Context())
				if !errors.Is(err, lost) || out.Phase == "reverified" || failed != attempt {
					t.Fatalf("attempt %d: result %+v, error %v, failed syncs %d", attempt, out, err, failed)
				}
				journal, err := readMigration(root)
				must(t, err)
				if journal.Phase != "staged" {
					t.Fatalf("journal advanced to %s after failed directory sync", journal.Phase)
				}
				barrier, err := os.Stat(marker)
				must(t, err)
				lock, err := os.Stat(filepath.Join(p.StateDir, daemonLock))
				must(t, err)
				if !os.SameFile(barrier, lock) {
					t.Fatal("startup barrier lost its hard link")
				}
				if d, err := p.LockDaemon(); err == nil {
					d.Close()
					t.Fatal("daemon started with unconfirmed directory sync")
				}
			}
			fail = false
			out, err := m.run(t.Context())
			if err != nil || out.Phase != "reverified" || out.Version != m.To || synced != 1 {
				t.Fatalf("resume: result %+v, error %v, successful target syncs %d", out, err, synced)
			}
			journal, err := readMigration(root)
			must(t, err)
			if journal.Phase != "reverified" {
				t.Fatalf("resume persisted phase %s", journal.Phase)
			}
			if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("startup barrier remains after reverification: %v", err)
			}
			d, err := p.LockDaemon()
			must(t, err)
			must(t, d.Close())
		})
	}
}

func testPairAfterBarrierRemoval(t *testing.T, m ringMigration, revision string, wantCLI, wantSelection, wantConfig, otherConfig []byte) {
	t.Helper()
	p := m.paths
	rollback := m.To == legacyRingVersion
	rootPath := binselect.Dir(p, binselect.RingTool)
	selection := filepath.Join(rootPath, "selected.json")
	journalPath := filepath.Join(rootPath, migrationJournal)
	marker := filepath.Join(p.StateDir, migrationBarrier)
	lockdown := filepath.Join(p.RingStateDir(), "lockdown.json")
	paths := []string{
		m.CLI, selection, p.RingConfigPath(), journalPath, lockdown,
		filepath.Join(rootPath, legacyBackup),
		filepath.Join(p.StateDir, daemonLock),
		filepath.Join(p.RingIdentityDir(), "untouched"),
		filepath.Join(p.RingStateDir(), "manual_stop.json"),
		filepath.Join(p.RingStateDir(), "auth_generation.json"),
	}
	type entry struct {
		info os.FileInfo
		data []byte
	}
	capture := func(t *testing.T, path string) entry {
		t.Helper()
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return entry{}
		}
		must(t, err)
		data, err := os.ReadFile(path)
		must(t, err)
		return entry{info, data}
	}
	snapshot := func(t *testing.T) map[string]entry {
		t.Helper()
		entries := make(map[string]entry, len(paths))
		for _, path := range paths {
			entries[path] = capture(t, path)
		}
		return entries
	}
	assertUnchanged := func(t *testing.T, before map[string]entry) {
		t.Helper()
		for path, was := range before {
			got := capture(t, path)
			if (was.info == nil) != (got.info == nil) ||
				was.info != nil && (!os.SameFile(was.info, got.info) || !bytes.Equal(was.data, got.data)) {
				t.Errorf("changed inode or contents at %s", path)
			}
		}
		if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("startup barrier should be absent: %v", err)
		}
	}
	dirs := []string{filepath.Dir(m.CLI), filepath.Dir(p.RingConfigPath()), rootPath, p.StateDir}
	if rollback {
		dirs = append(dirs, p.RingStateDir())
	}
	type inode struct{ dev, ino uint64 }
	dirsByInode := make(map[inode]string, len(dirs))
	for _, path := range dirs {
		var st unix.Stat_t
		must(t, unix.Stat(path, &st))
		dirsByInode[inode{uint64(st.Dev), uint64(st.Ino)}] = path
	}
	synced := make(map[string]int)
	failures := 0
	unconfirmed := errors.New("simulated directory sync failure after startup barrier unlink")
	m.syncDirHook = func(fd int) error {
		var st unix.Stat_t
		must(t, unix.Fstat(fd, &st))
		path := dirsByInode[inode{uint64(st.Dev), uint64(st.Ino)}]
		if path == p.StateDir {
			var barrier unix.Stat_t
			err := unix.Fstatat(fd, migrationBarrier, &barrier, unix.AT_SYMLINK_NOFOLLOW)
			if err == nil {
				return unix.Fsync(fd)
			}
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("cannot check startup barrier before directory sync: %v", err)
			}
			// The daemon lock must still be held at the last sync, even
			// though the startup barrier is gone.
			if d, err := p.LockDaemon(); err == nil {
				d.Close()
				t.Fatal("daemon lock released before the final state sync")
			}
			if failures < 2 {
				failures++
				return unconfirmed
			}
		}
		if err := unix.Fsync(fd); err != nil {
			return err
		}
		synced[path]++
		return nil
	}
	out, err := m.run(t.Context())
	var syncErr *store.ErrDirSyncUnconfirmed
	if !errors.Is(err, unconfirmed) || !errors.As(err, &syncErr) || out.Phase != "" || failures != 1 || synced[p.StateDir] != 0 {
		t.Fatalf("first sync after barrier unlink: result %+v, error %v, failed syncs %d", out, err, failures)
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("startup barrier should be absent after failed sync: %v", err)
	}
	root, err := store.OpenRoot(rootPath, false)
	must(t, err)
	defer root.Close()
	record, err := readMigration(root)
	must(t, err)
	if record.Phase != "reverified" || record.To != m.To {
		t.Fatalf("journal after barrier removal: %q to %q", record.Phase, record.To)
	}
	before := snapshot(t)
	if !bytes.Equal(before[m.CLI].data, wantCLI) || !bytes.Equal(before[selection].data, wantSelection) ||
		!bytes.Equal(before[p.RingConfigPath()].data, wantConfig) {
		t.Fatal("interruption did not leave the completed target")
	}

	clear(synced)
	for attempt := 1; attempt <= 2; attempt++ {
		out, err := m.run(t.Context())
		if attempt == 1 {
			if !errors.Is(err, unconfirmed) || out.Phase != "" || failures != 2 {
				t.Fatalf("completed retry: result %+v, error %v, failed syncs %d", out, err, failures)
			}
		} else if err != nil || out != (RingMigrationResult{Version: m.To, Revision: revision, Phase: "reverified", Lockdown: rollback}) {
			t.Fatalf("completed retry: result %+v, error %v", out, err)
		}
		for _, path := range dirs {
			want := attempt
			if path == p.StateDir {
				want--
			}
			if synced[path] != want {
				t.Errorf("retry %d: %s synced %d times, want %d", attempt, path, synced[path], want)
			}
		}
		assertUnchanged(t, before)
		d, err := p.LockDaemon()
		must(t, err)
		must(t, d.Close())
	}
	m.syncDirHook = nil

	// Snapshot after each mutation to detect attempts to repair the target
	// or rewrite evidence on a rejected retry.
	refuse := func(t *testing.T, req ringMigration) {
		t.Helper()
		before := snapshot(t)
		if out, err := req.run(t.Context()); err == nil || out.Phase != "" {
			t.Fatalf("accepted altered recovery evidence: result %+v, error %v", out, err)
		}
		assertUnchanged(t, before)
	}
	alter := func(t *testing.T, path string, data []byte) {
		t.Helper()
		old := capture(t, path)
		t.Cleanup(func() {
			if old.info == nil {
				must(t, os.Remove(path))
			} else {
				must(t, os.WriteFile(path, old.data, old.info.Mode().Perm()))
			}
		})
		must(t, os.WriteFile(path, data, 0600))
	}
	t.Run("old-cli-sha256", func(t *testing.T) {
		req := m
		req.OldCLISHA256 = strings.Repeat("0", 64)
		refuse(t, req)
	})
	t.Run("cli-path", func(t *testing.T) {
		req := m
		dir, err := filepath.EvalSymlinks(t.TempDir())
		must(t, err)
		req.CLI = filepath.Join(dir, "hoopa")
		must(t, os.WriteFile(req.CLI, wantCLI, 0700))
		paths = append(paths, req.CLI)
		defer func() { paths = paths[:len(paths)-1] }()
		refuse(t, req)
	})
	t.Run("selection", func(t *testing.T) {
		alter(t, selection, append(bytes.Clone(wantSelection), '\n'))
		refuse(t, m)
	})
	t.Run("configuration", func(t *testing.T) {
		alter(t, p.RingConfigPath(), otherConfig)
		refuse(t, m)
	})
	for _, phase := range []string{"stopped", "staged", "switched"} {
		t.Run("journal-"+phase, func(t *testing.T) {
			changed := record
			changed.Phase = phase
			data, err := changed.encode()
			must(t, err)
			alter(t, journalPath, data)
			refuse(t, m)
		})
	}
	if rollback {
		t.Run("lockdown", func(t *testing.T) {
			must(t, os.Rename(lockdown, lockdown+".saved"))
			t.Cleanup(func() { must(t, os.Rename(lockdown+".saved", lockdown)) })
			refuse(t, m)
		})
		t.Run("missing-current-installation", func(t *testing.T) {
			dir := filepath.Join(rootPath, buildinfo.Version)
			must(t, os.Rename(dir, dir+".saved"))
			t.Cleanup(func() { must(t, os.Rename(dir+".saved", dir)) })
			before := snapshot(t)
			out, err := m.run(t.Context())
			if err != nil || out != (RingMigrationResult{Version: m.To, Revision: revision, Phase: "reverified", Lockdown: true}) {
				t.Fatalf("completed rollback without unused newer companion: result %+v, error %v", out, err)
			}
			assertUnchanged(t, before)
		})
	}
}
