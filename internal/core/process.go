package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

const HomeDir = "mihomo-home"

type LaunchResult struct {
	Runtime             *CoreRuntimeState
	Started             bool
	ControllerConfirmed bool
	Version             string
	// Darwin foreground supervision retains a verified signaling handle until
	// exit. Exit delivers the direct child's status once, including signals.
	Child *platform.ProcessHandle
	Exit  <-chan error
}

// CheckLaunchPaths is the read-only preflight for managed log and home paths.
func CheckLaunchPaths(state *store.Root) error {
	logFD, err := state.OpenDirFD(logDir)
	if err == nil {
		var st unix.Stat_t
		if statErr := unix.Fstat(int(logFD.Fd()), &st); statErr != nil {
			logFD.Close()
			return statErr
		}
		if uint32(st.Mode)&0o777 != uint32(store.PrivateDirMode) {
			logFD.Close()
			return validationFailed("managed log directory must be writable mode 0700")
		}
		logs, err := store.RootFromDirFD(logFD)
		if err != nil {
			return err
		}
		defer logs.Close()
		if err := checkLogFiles(logs); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	home, err := state.OpenDir(HomeDir)
	if err == nil {
		defer home.Close()
		if _, err := checkHomeEntries(home); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func checkHomeEntries(home *store.Root) ([]string, error) {
	names, err := home.ReadDirNames(".")
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if name == "rulesets" {
			rsDir, err := home.OpenDir("rulesets")
			if err != nil {
				return nil, err
			}
			rsNames, err := rsDir.ReadDirNames(".")
			if err == nil {
				for _, rsName := range rsNames {
					if !store.IsRuleSetBlobFile(rsName) {
						rsDir.Close()
						return nil, validationFailed("unexpected entry in managed mihomo-home/rulesets")
					}
					f, openErr := rsDir.OpenFile(rsName, os.O_RDONLY)
					if openErr != nil {
						rsDir.Close()
						return nil, openErr
					}
					f.Close()
				}
			}
			rsDir.Close()
			if err != nil {
				return nil, err
			}
			continue
		}
		if !store.IsGeoDataFile(name) {
			return nil, validationFailed("unexpected entry in managed mihomo-home")
		}
		file, err := home.OpenFile(name, os.O_RDONLY)
		if err != nil {
			return nil, err
		}
		file.Close()
	}
	return names, nil
}

func stageHome(state *store.Root, bundle store.SnapshotBundle) (err error) {
	home, err := state.MkdirAll(HomeDir)
	if err != nil {
		return err
	}
	defer home.Close()
	names, err := checkHomeEntries(home)
	if err != nil {
		return err
	}
	if err := home.SetDirMode(store.PrivateDirMode); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, home.SetDirMode(store.ReadOnlyDirMode)) }()
	hasRulesetsDir := false
	for _, name := range names {
		if name == "rulesets" {
			hasRulesetsDir = true
			continue
		}
		if _, needed := bundle.Manifest.GeoDataDigests[name]; !needed {
			if err := home.RemoveFile(name); err != nil {
				return err
			}
		}
	}
	geoNames := make([]string, 0, len(bundle.Manifest.GeoDataDigests))
	for name := range bundle.Manifest.GeoDataDigests {
		geoNames = append(geoNames, name)
	}
	sort.Strings(geoNames)
	for _, name := range geoNames {
		data, err := store.ReadGeoDataBlob(state, bundle.Manifest.GeoDataDigests[name])
		if err != nil {
			return err
		}
		if !store.IsGeoDataFile(name) {
			return validationFailed("invalid managed GeoData filename")
		}
		if err := home.WriteFileAtomic(name, data, store.ReadOnlyFileMode); err != nil {
			return err
		}
	}
	neededRuleSets := make(map[string]struct{}, len(bundle.Manifest.RuleSetDigests))
	for _, digest := range bundle.Manifest.RuleSetDigests {
		neededRuleSets[digest] = struct{}{}
	}
	if len(neededRuleSets) == 0 {
		if hasRulesetsDir {
			rsDir, err := home.OpenDir("rulesets")
			if err != nil {
				return err
			}
			if err := rsDir.SetDirMode(store.PrivateDirMode); err != nil {
				rsDir.Close()
				return err
			}
			rsNames, err := rsDir.ReadDirNames(".")
			if err == nil {
				for _, rsName := range rsNames {
					if rmErr := rsDir.RemoveFile(rsName); rmErr != nil {
						err = rmErr
						break
					}
				}
			}
			rsDir.Close()
			if err != nil {
				return err
			}
			if err := home.RemoveDir("rulesets"); err != nil {
				return err
			}
		}
		return nil
	}
	rsDir, err := home.MkdirAll("rulesets")
	if err != nil {
		return err
	}
	defer rsDir.Close()
	if err := rsDir.SetDirMode(store.PrivateDirMode); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, rsDir.SetDirMode(store.ReadOnlyDirMode)) }()
	existingRS, err := rsDir.ReadDirNames(".")
	if err != nil {
		return err
	}
	for _, rsName := range existingRS {
		digest, ok := strings.CutSuffix(rsName, ".mrs")
		if !ok {
			return validationFailed("unexpected entry in managed mihomo-home/rulesets")
		}
		if _, needed := neededRuleSets[digest]; !needed {
			if err := rsDir.RemoveFile(rsName); err != nil {
				return err
			}
		}
	}
	neededRuleSetDigests := make([]string, 0, len(neededRuleSets))
	for digest := range neededRuleSets {
		neededRuleSetDigests = append(neededRuleSetDigests, digest)
	}
	sort.Strings(neededRuleSetDigests)
	for _, digest := range neededRuleSetDigests {
		data, err := store.ReadRuleSetBlob(state, digest)
		if err != nil {
			return err
		}
		if err := rsDir.WriteFileAtomic(digest+".mrs", data, store.ReadOnlyFileMode); err != nil {
			return err
		}
	}
	return nil
}

// Start uses the caller's validated executable FD. The daemon must hold its
// runtime mutex, publish the WAL, and verify any prior process has stopped.
func Start(ctx context.Context, state *store.Root, runID string, bin *os.File, bundle store.SnapshotBundle, secret string, verify PeerVerifyFunc) (LaunchResult, error) {
	if err := ctx.Err(); err != nil {
		return LaunchResult{}, err
	}
	if err := nativeLaunchCheck(); err != nil {
		return LaunchResult{}, err
	}
	if err := stageHome(state, bundle); err != nil {
		return LaunchResult{}, err
	}
	home, err := state.OpenPinnedSubdirFD(HomeDir)
	if err != nil {
		return LaunchResult{}, err
	}
	defer home.Close()
	for name, digest := range bundle.Manifest.GeoDataDigests {
		data, err := store.ReadPinnedGeoData(home, name)
		if err != nil || store.SHA256Hex(data) != digest {
			return LaunchResult{}, errors.New("staged Mihomo home failed GeoData verification")
		}
	}
	for _, digest := range bundle.Manifest.RuleSetDigests {
		data, err := store.ReadPinnedRuleSet(home, digest)
		if err != nil || store.SHA256Hex(data) != digest {
			return LaunchResult{}, errors.New("staged Mihomo home failed ruleset verification")
		}
	}
	cfg, err := state.OpenPinnedFileFD(path.Join("snapshots", bundle.Manifest.SnapshotID, "mihomo.yaml"))
	if err != nil {
		return LaunchResult{}, err
	}
	defer cfg.Close()
	yamlBytes, err := io.ReadAll(cfg)
	if err != nil {
		return LaunchResult{}, err
	}
	if store.SHA256Hex(yamlBytes) != bundle.Manifest.MihomoConfigSHA256 {
		return LaunchResult{}, store.ErrSnapshotCorrupt
	}
	launchConfigFD := cfg
	if runtime.GOOS == "darwin" {
		launchConfigFD, err = openAnonymousMihomoConfig(state, yamlBytes)
		if err != nil {
			return LaunchResult{}, err
		}
		defer launchConfigFD.Close()
	} else if _, err := cfg.Seek(0, io.SeekStart); err != nil {
		return LaunchResult{}, err
	}
	sensitive, err := logSensitiveValues(yamlBytes, secret)
	if err != nil {
		return LaunchResult{}, err
	}
	log, err := startLogSink(ctx, state, runID, bundle.Manifest.SnapshotID, sensitive)
	if err != nil {
		return LaunchResult{}, err
	}
	defer log.Close()
	return startCore(ctx, state, bin, home, launchConfigFD, log, bundle.Manifest, secret, verify)
}

func startCore(ctx context.Context, state *store.Root, bin, home, cfg, log *os.File, manifest store.RuntimeSnapshot, secret string, verify PeerVerifyFunc) (LaunchResult, error) {
	var result LaunchResult
	if err := ctx.Err(); err != nil {
		return result, err
	}
	var binary unix.Stat_t
	if err := unix.Fstat(int(bin.Fd()), &binary); err != nil {
		return result, err
	}
	bootID, err := platform.BootID()
	if err != nil {
		return result, err
	}
	goR, goW, err := os.Pipe()
	if err != nil {
		return result, err
	}
	defer goR.Close()
	defer goW.Close()
	errR, errW, err := os.Pipe()
	if err != nil {
		return result, err
	}
	defer errR.Close()
	defer errW.Close()
	cmd := exec.Command(selfExecutable, "_core-launch", "--live")
	cmd.Env = BuildMihomoChildEnv(launchHome)
	cmd.ExtraFiles = []*os.File{home, cfg, bin, goR, errW}
	cmd.Stdout, cmd.Stderr = log, log
	handle, _, err := startDetached(cmd)
	if err != nil {
		return result, err
	}
	defer handle.Close()
	if runtime.GOOS == "darwin" {
		exit := make(chan error, 1)
		result.Exit = exit
		defer func() { go reapCoreChild(cmd, result.Child, exit) }()
	}
	goR.Close()
	errW.Close()
	log.Close() // The child now owns the only write side of the log pipe.

	pid := cmd.Process.Pid
	start, err := platform.ProcessStarttime(pid)
	if err != nil {
		return result, err
	}
	if exited, err := handle.Exited(); exited || err != nil {
		return result, errors.Join(errors.New("Mihomo launcher exited before publication"), err)
	}
	digests := cloneStringMap(manifest.GeoDataDigests)
	if digests == nil {
		digests = map[string]string{}
	}
	var rsDigests map[string]string
	if len(manifest.RuleSetDigests) > 0 {
		rsDigests = cloneStringMap(manifest.RuleSetDigests)
	}
	record := &CoreRuntimeState{
		ProcessIdentity: platform.NativeProcessIdentity(pid, os.Geteuid(), bootID, start, uint64(binary.Dev), binary.Ino),
		ExePath:         bin.Name(), ControllerListen: manifest.ControllerListen,
		LoadedGeoDataDigests: digests, LoadedRuleSetDigests: rsDigests,
		StartedAt: time.Now().UTC(),
	}
	if err := state.WriteJSONAtomic(RuntimeFile, record); err != nil {
		return result, err
	}
	result.Runtime = record
	if err := ctx.Err(); err != nil {
		return result, err
	}
	identityCtx, cancel := context.WithTimeout(ctx, identityWindow)
	defer cancel()
	if _, err := goW.Write([]byte{1}); err != nil {
		return result, err
	}
	goW.Close()

	deadline, _ := identityCtx.Deadline()
	_ = errR.SetReadDeadline(deadline)
	report, err := io.ReadAll(io.LimitReader(errR, 4096))
	if len(report) > 0 {
		return result, fmt.Errorf("exec Mihomo: %s", store.Redact(strings.TrimSpace(string(report)), secret))
	}
	if err == nil {
		result.Started = true
	}
	if err := waitExecutable(identityCtx, handle, record.ProcessIdentity); err != nil {
		return result, err
	}
	if runtime.GOOS == "darwin" {
		// A path or a kqueue alone is insufficient after the helper execs.
		child, err := platform.OpenChildProcessHandle(cmd.Process, record.ProcessIdentity)
		if err != nil {
			return result, err
		}
		result.Child = child
	}
	result.Started = true
	result.Version, err = WaitController(ctx, *record, secret, verify)
	result.ControllerConfirmed = err == nil
	return result, err
}

// On Darwin keep the child unreaped while the handle can signal it. Closing
// the handle serializes with in-flight signals before Wait releases the PID.
func reapCoreChild(cmd *exec.Cmd, child *platform.ProcessHandle, exit chan<- error) {
	if child == nil {
		// Failed publication or unverified exec. This is still our direct child.
		_ = cmd.Process.Kill()
	} else {
		_ = child.Wait(context.Background())
		_ = child.Close()
	}
	exit <- cmd.Wait()
	close(exit)
}

func logSensitiveValues(config []byte, secret string) ([]string, error) {
	doc, err := store.ParseYAML(config)
	if err != nil {
		return nil, err
	}
	values := map[string]struct{}{secret: {}}
	var walk func(*yaml.Node, bool)
	walk = func(node *yaml.Node, sensitive bool) {
		switch node.Kind {
		case yaml.ScalarNode:
			if sensitive && node.Value != "" && node.ShortTag() != "!!null" {
				for _, line := range strings.Split(node.Value, "\n") {
					if line != "" {
						values[line] = struct{}{}
					}
				}
			}
		case yaml.MappingNode:
			for i := 0; i < len(node.Content); i += 2 {
				key := node.Content[i].Value
				switch key {
				case "uuid", "psk", "auth", "auth-str", "auth-key", "auth_key", "username", "token", "password", "private-key", "pre-shared-key":
					walk(node.Content[i+1], true)
				default:
					walk(node.Content[i+1], sensitive || store.SensitiveField(key))
				}
			}
		default:
			for _, item := range node.Content {
				walk(item, sensitive)
			}
		}
	}
	walk(doc, false)
	if len(values) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(values))
	for v := range values {
		out = append(out, v)
	}
	sort.Strings(out)
	return out, nil
}
