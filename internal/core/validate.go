package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const disabledGeoURLs = "\ngeox-url: {geoip: \"http://127.0.0.1:0/disabled\", mmdb: \"http://127.0.0.1:0/disabled\", geosite: \"http://127.0.0.1:0/disabled\", asn: \"http://127.0.0.1:0/disabled\"}\n"

// ErrValidateExec reports that the Mihomo binary could not be executed for
// validation (e.g. ENOEXEC), distinct from Mihomo rejecting the config.
var ErrValidateExec = errors.New("could not execute Mihomo validation")

func validationFailed(message string) error {
	return fmt.Errorf("%w: %s", store.ErrValidation, message)
}

// OpenMihomoBinary opens the external executable as a regular file and
// records its identity. The caller retains the FD through validation and exec.
func OpenMihomoBinary(binary string) (*os.File, platform.FileIdentity, error) {
	return OpenMihomoBinaryFor(store.Paths{}, binary)
}

// OpenMihomoBinaryFor honors the selection for this workspace before PATH.
func OpenMihomoBinaryFor(paths store.Paths, binary string) (*os.File, platform.FileIdentity, error) {
	path, err := binselect.ResolveForLaunch(paths, "mihomo", binary)
	if err != nil {
		return nil, platform.FileIdentity{}, validationFailed("could not find the configured Mihomo binary")
	}
	return openMihomoFD(path)
}

func openMihomoFD(path string) (*os.File, platform.FileIdentity, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, platform.FileIdentity{}, validationFailed("could not open the Mihomo executable")
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o111 == 0 {
		unix.Close(fd)
		return nil, platform.FileIdentity{}, validationFailed("Mihomo executable must be a regular executable file")
	}
	return os.NewFile(uintptr(fd), path), platform.FileIdentity{Dev: uint64(st.Dev), Ino: st.Ino}, nil
}

// ValidateExecFunc runs validation with the three pinned descriptors. Tests
// can inject an in-process validator or wrap the real child runner.
type ValidateExecFunc func(ctx context.Context, valDirFD, valCfgFD, binFD *os.File) ([]byte, error)

func RunMihomoValidation(ctx context.Context, valDirFD, valCfgFD, binFD *os.File) ([]byte, error) {
	return RunMihomoValidationWithSafePaths(ctx, valDirFD, valCfgFD, binFD, "")
}

// ValidateConfigFD runs a prechecked config with the caller's pinned binary.
// All staging happens under scratch. GeoData is verified through the exact
// directory FD passed to the child before and after it runs.
func ValidateConfigFD(ctx context.Context, scratch *store.Root, binFD *os.File, config []byte, geodata map[string][]byte, run ValidateExecFunc) (resultErr error) {
	return ValidateConfigFDWithRuleSets(ctx, scratch, binFD, config, geodata, nil, run)
}

// ValidateConfigFDWithRuleSets validates a config alongside both GeoData and
// pinned binary .mrs ruleset blobs staged read-only under mihomo-home/rulesets/.
func ValidateConfigFDWithRuleSets(ctx context.Context, scratch *store.Root, binFD *os.File, config []byte, geodata, rulesets map[string][]byte, run ValidateExecFunc) (resultErr error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if run == nil {
		if err := nativeLaunchCheck(); err != nil {
			return err
		}
		run = RunMihomoValidation
	}
	if scratch == nil || binFD == nil {
		return validationFailed("validation requires a scratch directory and pinned Mihomo executable")
	}

	stageName := ".validate-" + rand.Text()
	stage, err := scratch.CreateDir(stageName)
	if err != nil {
		return err
	}
	defer stage.Close()
	defer func() {
		resultErr = errors.Join(resultErr, ignoreMissing(scratch.RemoveDir(stageName)))
	}()

	home, err := stage.CreateDir("mihomo-home")
	if err != nil {
		return err
	}
	defer home.Close()
	var rsDigests []string
	var rulesetsCreated bool
	defer func() {
		resultErr = errors.Join(resultErr, home.SetDirMode(store.PrivateDirMode))
		if rulesetsCreated {
			if rsDir, openErr := home.OpenDir("rulesets"); openErr == nil {
				resultErr = errors.Join(resultErr, rsDir.SetDirMode(store.PrivateDirMode))
				for _, digest := range rsDigests {
					resultErr = errors.Join(resultErr, ignoreMissing(rsDir.RemoveFile(digest+".mrs")))
				}
				rsDir.Close()
				resultErr = errors.Join(resultErr, ignoreMissing(home.RemoveDir("rulesets")))
			}
		}
		for name := range geodata {
			if store.IsGeoDataFile(name) {
				resultErr = errors.Join(resultErr, ignoreMissing(home.RemoveFile(name)))
			}
		}
		resultErr = errors.Join(resultErr, ignoreMissing(stage.RemoveDir("mihomo-home")))
	}()
	digests := make(map[string]string, len(geodata))
	for name, data := range geodata {
		if !store.IsGeoDataFile(name) {
			return validationFailed("unexpected validation GeoData filename")
		}
		if err := home.WriteFileAtomic(name, data, store.ReadOnlyFileMode); err != nil {
			return err
		}
		digests[name] = store.SHA256Hex(data)
	}
	if len(rulesets) > 0 {
		rsDir, err := home.CreateDir("rulesets")
		if err != nil {
			return err
		}
		rulesetsCreated = true
		for digest, data := range rulesets {
			if !store.IsSHA256(digest) || store.SHA256Hex(data) != digest {
				rsDir.Close()
				return validationFailed("unexpected validation ruleset blob digest")
			}
			if err := rsDir.WriteFileAtomic(digest+".mrs", data, store.ReadOnlyFileMode); err != nil {
				rsDir.Close()
				return err
			}
			rsDigests = append(rsDigests, digest)
		}
		if err := rsDir.SetDirMode(store.ReadOnlyDirMode); err != nil {
			rsDir.Close()
			return err
		}
		rsDir.Close()
	}
	if err := home.SetDirMode(store.ReadOnlyDirMode); err != nil {
		return err
	}
	valConfig := append(bytes.Clone(config), disabledGeoURLs...)
	dirFD, err := stage.OpenPinnedSubdirFD("mihomo-home")
	if err != nil {
		return err
	}
	defer dirFD.Close()
	configFD, err := openAnonymousMihomoConfig(stage, valConfig)
	if err != nil {
		return err
	}
	defer configFD.Close()
	if err := verifyStagedGeoData(dirFD, digests); err != nil {
		return err
	}
	if err := verifyStagedRuleSets(dirFD, rsDigests); err != nil {
		return err
	}
	output, runErr := run(ctx, dirFD, configFD, binFD)
	if err := verifyStagedGeoData(dirFD, digests); err != nil {
		return err
	}
	if err := verifyStagedRuleSets(dirFD, rsDigests); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if bytes.Contains(bytes.ToLower(output), []byte("remove and download")) {
		return validationFailed("Mihomo attempted to replace validation GeoData")
	}
	if runErr != nil {
		if errors.Is(runErr, ErrValidateExec) {
			return runErr
		}
		var errno unix.Errno
		if errors.As(runErr, &errno) {
			return fmt.Errorf("could not run Mihomo validation: %w", errno)
		}
		// Mihomo may include proxy credentials from the candidate in errors.
		// Keep its raw output out of the daemon and CLI diagnostics.
		return validationFailed("Mihomo rejected the staged configuration")
	}
	return nil
}

func verifyStagedGeoData(dir *os.File, digests map[string]string) error {
	for name, digest := range digests {
		data, err := store.ReadPinnedGeoData(dir, name)
		if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, store.ErrValidation) {
			return fmt.Errorf("read staged GeoData %s: %w", name, err)
		}
		if err != nil || store.SHA256Hex(data) != digest {
			return validationFailed("staged GeoData changed: " + name)
		}
	}
	return nil
}

func verifyStagedRuleSets(dir *os.File, digests []string) error {
	for _, digest := range digests {
		data, err := store.ReadPinnedRuleSet(dir, digest)
		if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, store.ErrValidation) {
			return fmt.Errorf("read staged ruleset %s: %w", digest, err)
		}
		if err != nil || store.SHA256Hex(data) != digest {
			return validationFailed("staged ruleset changed: " + digest)
		}
	}
	return nil
}

func ignoreMissing(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
