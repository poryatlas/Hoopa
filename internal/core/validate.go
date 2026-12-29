package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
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

// OpenRunningMihomoBinary pins the verified executable of a running core for
// same-PID reload validation, including when its original path was replaced.
func OpenRunningMihomoBinary(expected platform.ProcessIdentity) (*os.File, error) {
	pidfd, err := platform.OpenVerifiedPidfd(expected)
	if err != nil {
		return nil, err
	}
	defer unix.Close(pidfd)
	file, identity, err := openMihomoFD("/proc/" + strconv.Itoa(expected.PID) + "/exe")
	if err != nil {
		return nil, err
	}
	exited, err := platform.PidfdExited(pidfd)
	if err != nil || exited || identity.Dev != expected.ExeDev || identity.Ino != expected.ExeIno {
		file.Close()
		if err != nil {
			return nil, err
		}
		return nil, platform.ErrProcessIdentity
	}
	return file, nil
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

func RunMihomoValidationWithSafePaths(ctx context.Context, valDirFD, valCfgFD, binFD *os.File, safePaths string) ([]byte, error) {
	errR, errW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer errR.Close()
	launchArgs := []string{"_core-launch", "--validate"}
	if safePaths != "" {
		launchArgs = append(launchArgs, "--safe-paths="+safePaths)
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", launchArgs...)
	cmd.Env = BuildMihomoChildEnv(launchHome)
	cmd.ExtraFiles = []*os.File{valDirFD, valCfgFD, binFD, errW}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		errW.Close()
		return nil, err
	}
	errW.Close()
	helperErr, _ := io.ReadAll(errR)
	waitErr := cmd.Wait()
	if trimmed := strings.TrimSpace(string(helperErr)); trimmed != "" {
		return out.Bytes(), fmt.Errorf("%w: %s", ErrValidateExec, trimmed)
	}
	return out.Bytes(), waitErr
}

// ValidateConfigFD runs a prechecked config with the caller's pinned binary.
// All staging happens under scratch. GeoData is verified through the exact
// directory FD passed to the child before and after it runs.
func ValidateConfigFD(ctx context.Context, scratch *store.Root, binFD *os.File, config []byte, geodata map[string][]byte, run ValidateExecFunc) (resultErr error) {
	return ValidateConfigFDWithRuleSets(ctx, scratch, binFD, config, geodata, nil, run)
}

// ValidateConfigFDWithRuleSets validates a config alongside both GeoData and
// pinned binary .mrs ruleset blobs staged read-only under mihomo-home/rulesets/.
func ValidateConfigFDWithRuleSets(ctx context.Context, scratch *store.Root, binFD *os.File, config []byte, geodata, rulesets map[string][]byte, run ValidateExecFunc) error {
	return ValidateConfigFDWithTailscale(ctx, scratch, binFD, config, geodata, rulesets, nil, run)
}

// ValidateConfigFDWithTailscale injects verified credential references into
// the anonymous validation config passed to the child.
func ValidateConfigFDWithTailscale(ctx context.Context, scratch *store.Root, binFD *os.File, config []byte, geodata, rulesets map[string][]byte, outbounds []store.SnapshotTailscaleOutbound, run ValidateExecFunc) (resultErr error) {
	if err := ctx.Err(); err != nil {
		return err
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
	var tsEgressPath string
	defer func() {
		if tsEgressPath != "" {
			_ = os.RemoveAll(tsEgressPath)
		}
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
	rewrittenConfig, egressSafePath, err := substituteValidationTailscaleStateDirs(stage, config)
	tsEgressPath = egressSafePath
	if err != nil {
		return err
	}
	rewrittenConfig, _, err = InjectTailscaleAuthKeys(rewrittenConfig, outbounds)
	if err != nil {
		return err
	}
	if run == nil {
		sp := egressSafePath
		run = func(c context.Context, dFD, cFD, bFD *os.File) ([]byte, error) {
			return RunMihomoValidationWithSafePaths(c, dFD, cFD, bFD, sp)
		}
	}
	valConfig := append(bytes.Clone(rewrittenConfig), disabledGeoURLs...)
	dirFD, err := stage.OpenPinnedSubdirFD("mihomo-home")
	if err != nil {
		return err
	}
	defer dirFD.Close()
	configFD, err := openAnonymousMihomoConfig(valConfig)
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

// openAnonymousMihomoConfig supplies an immutable read-only config descriptor
// without writing any configuration to the filesystem.
func openAnonymousMihomoConfig(config []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate("hoopa-mihomo-config", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "hoopa-mihomo-config")
	defer file.Close()
	if _, err := file.Write(config); err != nil {
		return nil, err
	}
	if err := file.Chmod(store.ReadOnlyFileMode); err != nil {
		return nil, err
	}
	if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); err != nil {
		return nil, err
	}
	return os.Open("/proc/self/fd/" + strconv.Itoa(fd))
}

// BindUserspaceSOCKS replaces the managed proxy even in older snapshots that
// compiled the configured loopback address directly. Without a live bridge,
// Mihomo keeps the pinned group and rejects it locally.
func BindUserspaceSOCKS(config []byte, manifest store.RuntimeSnapshot, endpoint *store.UserspaceSOCKSEndpoint) ([]byte, error) {
	name := manifest.UserspaceSOCKSProxyName()
	if name == "" {
		return config, nil
	}
	doc, err := store.ParseYAML(config)
	if err != nil {
		return nil, err
	}
	var found bool
	for _, proxy := range mihomoProxyNodes(doc) {
		if key := mappingValue(proxy, "name"); key == nil || key.Value != name {
			continue
		}
		if found || proxy.Anchor != "" {
			return nil, validationFailed("ambiguous userspace Tailscale proxy")
		}
		found = true
		values := map[string]any{"name": name, "type": "reject"}
		if endpoint != nil {
			addr, err := store.ParseLoopbackAddrPort(endpoint.Listen)
			if err != nil || !store.IsSHA256(endpoint.Fingerprint) {
				return nil, validationFailed("invalid userspace Tailscale bridge identity")
			}
			values["type"], values["tls"] = "socks5", true
			values["server"], values["port"] = addr.Addr().String(), addr.Port()
			values["fingerprint"] = endpoint.Fingerprint
		}
		if err := proxy.Encode(values); err != nil {
			return nil, err
		}
	}
	if !found {
		return nil, validationFailed("missing userspace Tailscale proxy")
	}
	return yaml.Marshal(doc)
}

// InjectTailscaleAuthKeys uses the file contents pinned by the manifest to
// build a transient Mihomo config and the corresponding log redactions.
func InjectTailscaleAuthKeys(config []byte, outbounds []store.SnapshotTailscaleOutbound) ([]byte, []string, error) {
	var refs map[string]store.SnapshotTailscaleOutbound
	for _, ob := range outbounds {
		if ob.AuthKeyFile == "" {
			continue
		}
		if refs == nil {
			refs = make(map[string]store.SnapshotTailscaleOutbound)
		}
		if _, duplicate := refs[ob.ProxyName]; duplicate {
			return nil, nil, validationFailed("duplicate Tailscale auth key reference")
		}
		refs[ob.ProxyName] = ob
	}
	if len(refs) == 0 {
		return config, nil, nil
	}
	doc, err := store.ParseYAML(config)
	if err != nil {
		return nil, nil, err
	}
	var secrets []string
	injected := make(map[string]bool, len(refs))
	for _, proxy := range mihomoProxyNodes(doc) {
		name := mappingValue(proxy, "name")
		if name == nil {
			continue
		}
		ob, ok := refs[name.Value]
		if !ok {
			continue
		}
		kind := mappingValue(proxy, "type")
		if kind == nil || kind.Value != "tailscale" || proxy.Anchor != "" || injected[ob.ProxyName] ||
			mappingValue(proxy, "auth-key") != nil || mappingValue(proxy, "auth_key") != nil {
			return nil, nil, validationFailed("unexpected proxy definition for Tailscale auth key reference")
		}
		key, digest, err := readSnapshotTailscaleAuthKey(ob)
		if err != nil {
			return nil, nil, err
		}
		if digest != ob.AuthKeySHA256 {
			return nil, nil, validationFailed("auth_key_file changed for Tailscale outbound " + ob.Name)
		}
		proxy.Content = append(proxy.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "auth-key"},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		)
		secrets = append(secrets, key)
		injected[ob.ProxyName] = true
	}
	if len(injected) != len(refs) {
		return nil, nil, validationFailed("missing proxy for Tailscale auth key reference")
	}
	payload, err := yaml.Marshal(doc)
	if err != nil {
		return nil, nil, validationFailed("could not render Mihomo config with Tailscale credentials")
	}
	return payload, secrets, nil
}

// UseCurrentTailscaleAuthKeyDigests prepares an in-memory copy of a verified
// snapshot for restoration with the current contents of its credential files.
// The original snapshot remains the authority for the non-secret definition.
func UseCurrentTailscaleAuthKeyDigests(manifest store.RuntimeSnapshot) (store.RuntimeSnapshot, error) {
	cloned := false
	for i, ob := range manifest.TailscaleOutbounds {
		if ob.AuthKeyFile == "" {
			continue
		}
		_, digest, err := readSnapshotTailscaleAuthKey(ob)
		if err != nil {
			return manifest, err
		}
		if digest == ob.AuthKeySHA256 {
			continue
		}
		if !cloned {
			manifest.TailscaleOutbounds = slices.Clone(manifest.TailscaleOutbounds)
			cloned = true
		}
		manifest.TailscaleOutbounds[i].AuthKeySHA256 = digest
	}
	return manifest, nil
}

func readSnapshotTailscaleAuthKey(ob store.SnapshotTailscaleOutbound) (string, string, error) {
	if ob.Kind != "mihomo-native" || store.ValidateTailscaleOutboundName(ob.Name) != nil ||
		ob.ProxyName != "hoopa-ts-"+ob.Name || !store.IsSHA256(ob.AuthKeySHA256) {
		return "", "", validationFailed("invalid Tailscale auth key reference in snapshot")
	}
	key, err := store.ReadTailscaleAuthKeyFile(ob.AuthKeyFile)
	if err != nil {
		return "", "", fmt.Errorf("Tailscale outbound %s: %w", ob.Name, err)
	}
	return key, store.SHA256Hex([]byte(key)), nil
}

func mappingValue(mapping *yaml.Node, key string) *yaml.Node {
	if mapping.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(mapping.Content); i += 2 {
			if mapping.Content[i].Value == key {
				return mapping.Content[i+1]
			}
		}
	}
	return nil
}

func mihomoProxyNodes(doc *yaml.Node) []*yaml.Node {
	if len(doc.Content) > 0 {
		if proxies := mappingValue(doc.Content[0], "proxies"); proxies != nil && proxies.Kind == yaml.SequenceNode {
			return proxies.Content
		}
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

// substituteValidationTailscaleStateDirs rewrites any type: tailscale proxy
// state-dir in the validation YAML copy to an ephemeral 0700 directory under
// the TmpDir validation stage so dry-run/validation never writes to persistent
// <StateDir>/tailscale/egress/<name>.
func substituteValidationTailscaleStateDirs(stage *store.Root, config []byte) ([]byte, string, error) {
	if !bytes.Contains(config, []byte("state-dir:")) {
		return config, "", nil
	}
	doc, err := store.ParseYAML(config)
	if err != nil {
		return config, "", nil
	}
	var egressRoot *store.Root
	var egressPath string
	for idx, item := range mihomoProxyNodes(doc) {
		proxyType := mappingValue(item, "type")
		stateDirVal := mappingValue(item, "state-dir")
		if proxyType == nil || proxyType.Value != "tailscale" || stateDirVal == nil || stateDirVal.Value == "" {
			continue
		}
		if egressRoot == nil {
			egressRoot, err = stage.CreateDir("ts-egress")
			if err != nil {
				return nil, "", err
			}
			defer egressRoot.Close()
			egressPath = filepath.Join(stage.Path(), "ts-egress")
		}
		subName := fmt.Sprintf("ts-%d", idx)
		if proxyName := mappingValue(item, "name"); proxyName != nil {
			if cleaned := strings.TrimPrefix(proxyName.Value, "hoopa-ts-"); store.ValidateTailscaleOutboundName(cleaned) == nil {
				subName = cleaned
			}
		}
		subDir, err := egressRoot.CreateDir(subName)
		if err != nil {
			return nil, egressPath, err
		}
		subDir.Close()
		stateDirVal.Kind = yaml.ScalarNode
		stateDirVal.Tag = "!!str"
		stateDirVal.Value = filepath.Join(egressPath, subName)
	}
	if egressRoot == nil {
		return config, "", nil
	}
	rewritten, err := yaml.Marshal(doc)
	return rewritten, egressPath, err
}
