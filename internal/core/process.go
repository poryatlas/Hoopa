package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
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
}

// CheckLaunchPaths is the read-only preflight for managed log and home paths.
func CheckLaunchPaths(state *store.Root) error {
	return CheckLaunchPathsForManifest(state, store.RuntimeSnapshot{})
}

// CheckLaunchPathsForManifest also checks the egress directories the snapshot
// will use. The launch verifies its descriptors again before using them.
func CheckLaunchPathsForManifest(state *store.Root, manifest store.RuntimeSnapshot) error {
	logFD, err := state.OpenDirFD(logDir)
	if err == nil {
		var st unix.Stat_t
		if statErr := unix.Fstat(int(logFD.Fd()), &st); statErr != nil {
			logFD.Close()
			return statErr
		}
		if st.Mode&0o777 != uint32(store.PrivateDirMode) {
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
	return checkTailscaleEgressPaths(state, manifest.TailscaleOutbounds)
}

func checkTailscaleEgressPaths(state *store.Root, outbounds []store.SnapshotTailscaleOutbound) error {
	if !slices.ContainsFunc(outbounds, func(ob store.SnapshotTailscaleOutbound) bool {
		return ob.Kind == "mihomo-native"
	}) {
		return nil
	}
	egressFD, err := state.OpenDirFD("tailscale/egress")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	egressDir, err := store.RootFromDirFD(egressFD)
	if err != nil {
		return err
	}
	defer egressDir.Close()
	for _, ob := range outbounds {
		if ob.Kind != "mihomo-native" {
			continue
		}
		if err := store.ValidateTailscaleOutboundName(ob.Name); err != nil {
			return err
		}
		subFD, err := egressDir.OpenDirFD(ob.Name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		subFD.Close()
	}
	return nil
}

func prepareTailscaleEgressDirs(state *store.Root, manifest store.RuntimeSnapshot) (string, error) {
	var native []store.SnapshotTailscaleOutbound
	for _, ob := range manifest.TailscaleOutbounds {
		if ob.Kind == "mihomo-native" {
			native = append(native, ob)
		}
	}
	if len(native) == 0 {
		return "", nil
	}
	egressRoot, err := state.MkdirAll(path.Join("tailscale", "egress"))
	if err != nil {
		return "", err
	}
	defer egressRoot.Close()
	if err := egressRoot.SetDirMode(store.PrivateDirMode); err != nil {
		return "", err
	}
	egressPath := filepath.Join(state.Path(), "tailscale", "egress")
	for _, ob := range native {
		wantDir := filepath.Join(egressPath, ob.Name)
		if ob.StateDir != wantDir {
			return "", validationFailed("unexpected state-dir for Tailscale outbound " + ob.Name)
		}
		sub, err := egressRoot.MkdirAll(ob.Name)
		if err != nil {
			return "", err
		}
		if err := sub.SetDirMode(store.PrivateDirMode); err != nil {
			sub.Close()
			return "", err
		}
		sub.Close()
	}
	return egressPath, nil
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
	for _, name := range slices.Sorted(maps.Keys(bundle.Manifest.GeoDataDigests)) {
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
	for _, digest := range slices.Sorted(maps.Keys(neededRuleSets)) {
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
func Start(ctx context.Context, state *store.Root, runID string, bin *os.File, bundle store.SnapshotBundle, secret string, verify PeerVerifyFunc, endpoint *store.UserspaceSOCKSEndpoint) (LaunchResult, error) {
	if err := ctx.Err(); err != nil {
		return LaunchResult{}, err
	}
	if err := stageHome(state, bundle); err != nil {
		return LaunchResult{}, err
	}
	safePaths, err := prepareTailscaleEgressDirs(state, bundle.Manifest)
	if err != nil {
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
	injected, authKeys, err := InjectTailscaleAuthKeys(yamlBytes, bundle.Manifest.TailscaleOutbounds)
	if err != nil {
		return LaunchResult{}, err
	}
	injected, err = BindUserspaceSOCKS(injected, bundle.Manifest, endpoint)
	if err != nil {
		return LaunchResult{}, err
	}
	launchConfigFD := cfg
	if len(authKeys) > 0 || bundle.Manifest.UserspaceSOCKSProxyName() != "" {
		launchConfigFD, err = openAnonymousMihomoConfig(injected)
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
	log, err := startLogSink(ctx, state, runID, bundle.Manifest.SnapshotID, append(sensitive, authKeys...))
	if err != nil {
		return LaunchResult{}, err
	}
	defer log.Close()
	return startCore(ctx, state, bin, home, launchConfigFD, log, bundle.Manifest, secret, safePaths, verify)
}

func startCore(ctx context.Context, state *store.Root, bin, home, cfg, log *os.File, manifest store.RuntimeSnapshot, secret, safePaths string, verify PeerVerifyFunc) (LaunchResult, error) {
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
	launchArgs := []string{"_core-launch", "--live"}
	if safePaths != "" {
		launchArgs = append(launchArgs, "--safe-paths="+safePaths)
	}
	cmd := exec.Command("/proc/self/exe", launchArgs...)
	cmd.Env = BuildMihomoChildEnv(launchHome)
	cmd.ExtraFiles = []*os.File{home, cfg, bin, goR, errW}
	cmd.Stdout, cmd.Stderr = log, log
	pidfd := -1
	_, err = startDetached(cmd, &pidfd)
	if err != nil {
		return result, err
	}
	defer unix.Close(pidfd)
	goR.Close()
	errW.Close()
	log.Close() // The child now owns the only write side of the log pipe.

	pid := cmd.Process.Pid
	start, err := platform.ProcessStarttime(pid)
	if err != nil {
		return result, err
	}
	if exited, err := platform.PidfdExited(pidfd); exited || err != nil {
		return result, errors.Join(errors.New("Mihomo launcher exited before publication"), err)
	}
	digests := maps.Clone(manifest.GeoDataDigests)
	if digests == nil {
		digests = map[string]string{}
	}
	var rsDigests map[string]string
	if len(manifest.RuleSetDigests) > 0 {
		rsDigests = maps.Clone(manifest.RuleSetDigests)
	}
	var tsDigests map[string]string
	if len(manifest.TailscaleOutbounds) > 0 {
		tsDigests = MihomoNativeTailscaleDigests(manifest.TailscaleOutbounds)
	}
	record := &CoreRuntimeState{
		ProcessIdentity: platform.ProcessIdentity{
			CoreIdentity: route.CoreIdentity{BootID: bootID, PID: pid, Starttime: start},
			UID:          os.Geteuid(), ExeDev: uint64(binary.Dev), ExeIno: binary.Ino,
		},
		ExePath: bin.Name(), ControllerListen: manifest.ControllerListen,
		LoadedGeoDataDigests: digests, LoadedRuleSetDigests: rsDigests,
		LoadedTailscaleOutbounds: tsDigests, StartedAt: time.Now().UTC(),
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
	if err := waitExecutable(identityCtx, pidfd, record.ProcessIdentity); err != nil {
		return result, err
	}
	result.Started = true
	result.Version, err = WaitController(ctx, *record, secret, verify)
	result.ControllerConfirmed = err == nil
	return result, err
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
	return slices.Sorted(maps.Keys(values)), nil
}
