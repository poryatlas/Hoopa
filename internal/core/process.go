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
// The launch also verifies every descriptor before using it.
func CheckLaunchPaths(state *store.Root) error {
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
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer home.Close()
	_, err = checkHomeEntries(home)
	return err
}

func checkHomeEntries(home *store.Root) ([]string, error) {
	names, err := home.ReadDirNames(".")
	if err != nil {
		return nil, err
	}
	for _, name := range names {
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
	for _, name := range names {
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
	return nil
}

// Start uses the caller's validated executable FD. The daemon must hold its
// runtime mutex, publish the WAL, and verify any prior process has stopped.
func Start(ctx context.Context, state *store.Root, runID string, bin *os.File, bundle store.SnapshotBundle, secret string, verify PeerVerifyFunc) (LaunchResult, error) {
	if err := ctx.Err(); err != nil {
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
	if _, err := cfg.Seek(0, io.SeekStart); err != nil {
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
	return startCore(ctx, state, bin, home, cfg, log, bundle.Manifest, secret, verify)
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
	cmd := exec.Command("/proc/self/exe", "_core-launch", "--live")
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
	record := &CoreRuntimeState{
		ProcessIdentity: platform.ProcessIdentity{
			CoreIdentity: route.CoreIdentity{BootID: bootID, PID: pid, Starttime: start},
			UID:          os.Geteuid(), ExeDev: uint64(binary.Dev), ExeIno: binary.Ino,
		},
		ExePath: bin.Name(), ControllerListen: manifest.ControllerListen,
		LoadedGeoDataDigests: digests, StartedAt: time.Now().UTC(),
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
				case "uuid", "psk", "auth", "auth-str", "username", "token", "password", "private-key", "pre-shared-key":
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
