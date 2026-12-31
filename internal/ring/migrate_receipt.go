package ring

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const (
	LegacyReceiptFile     = "ring/legacy-cleanup-receipt.json"
	LegacyOriginFile      = "ring/legacy-cleanup-origin.sha256"
	LegacyMaintenanceFile = "ring/legacy-maintenance.json"
	LegacyServeURL        = "http://local-tailscaled.sock/localapi/v0/serve-config"
)

var errLegacyEvidence = errors.New("legacy evidence could not be verified")

// LegacyCleanupReceipt contains only observations made by the live transition
// daemon. Exit and listener release must be established separately by the reader.
type LegacyCleanupReceipt struct {
	SchemaVersion string `json:"schema_version"`
	LegacyBindings
	Daemon           LegacyProcess  `json:"daemon"`
	Core             *LegacyProcess `json:"core,omitempty"`
	DaemonDigest     string         `json:"daemon_process_digest"`
	Sealed           bool           `json:"sealed_maintenance"`
	ServeDigest      string         `json:"serve_config_digest"`
	HostPeerDigest   string         `json:"host_peer_digest,omitempty"`
	VerifiedAtUnixMS int64          `json:"verified_at_unix_ms"`
}

type LegacyBindings struct {
	HomeDigest      string `json:"home_digest"`
	IdentityDigest  string `json:"identity_digest"`
	OwnershipDigest string `json:"ownership_digest"`
}

type LegacyProcess struct {
	Identity platform.ProcessIdentity `json:"identity"`
	Listen   string                   `json:"listen"`
}

func (p LegacyProcess) Digest() string {
	id := p.Identity
	id.Platform = store.ProcessPlatform(id.Platform)
	data, _ := store.CanonicalJSON(id)
	return store.SHA256Hex(data)
}

func (p LegacyProcess) valid() bool {
	_, err := store.ParseLoopbackAddrPort(p.Listen)
	return err == nil && p.Identity.Valid() && p.Identity.UID == os.Geteuid()
}

func (p LegacyProcess) Exited(ctx context.Context) bool {
	// A recycled PID or an inaccessible process is ambiguous, never proof.
	if !p.valid() || !errors.Is(unix.Kill(p.Identity.PID, 0), unix.ESRCH) {
		return false
	}
	ap, _ := store.ParseLoopbackAddrPort(p.Listen)
	conflict, err := platform.TCPListenConflictContext(ctx, ap)
	return err == nil && !conflict
}

func LegacyCore(state *store.Root) (*LegacyProcess, error) {
	data, err := state.ReadFile("core.json")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var p LegacyProcess
	var record struct {
		Listen string `json:"controller_listen"`
	}
	if err != nil || json.Unmarshal(data, &record) != nil || json.Unmarshal(data, &p.Identity) != nil {
		return nil, errLegacyEvidence
	}
	p.Listen = record.Listen
	if !p.valid() {
		return nil, errLegacyEvidence
	}
	return &p, nil
}

// Bind the inventory to the inode and change time as well as the contents.
// Identity files are opaque. Never open a node's state, even to hash it.
func legacyStamp(s unix.Stat_t) string {
	return fmt.Sprintf("%d/%d/%d/%d/%d/%d", s.Dev, s.Ino, s.Size, s.Mode, s.Ctim.Nano(), s.Mtim.Nano())
}

func legacyTree(root *store.Root, name string, entries map[string]string, depth int) error {
	if depth > 12 || len(entries) > 10000 {
		return errLegacyEvidence
	}
	var st unix.Stat_t
	err := unix.Fstatat(root.FD(), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, fs.ErrNotExist) && depth == 0 {
		return nil
	}
	if err != nil || int(st.Uid) != os.Geteuid() || st.Mode&0077 != 0 {
		return errLegacyEvidence
	}
	entries[name] = legacyStamp(st)
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		if st.Nlink != 1 {
			return errLegacyEvidence
		}
	case unix.S_IFDIR:
		names, err := root.ReadDirNames(name)
		if err != nil {
			return err
		}
		for _, child := range names {
			if err := legacyTree(root, filepath.Join(name, child), entries, depth+1); err != nil {
				return err
			}
		}
	default:
		return errLegacyEvidence
	}
	return nil
}

type legacyInventory struct {
	LegacyBindings
	config                        store.TailscaleConfig
	gate                          store.GateRuntimeState
	files                         map[string][]byte
	configured, invalidOptions    bool
	gateExists, userspace, native bool
	snapshot, socket, other       bool
	coreRunning                   bool
}

func (v legacyInventory) host() bool {
	return v.config.EffectiveMode() == "host" || v.gate.Mode == "host"
}
func (v legacyInventory) pending() bool {
	s := v.gate
	return len(s.Leases) > 0 || s.MappingsPending || s.PendingServeReset || s.FailClosedServeReset || s.ProcessCleanupFailed ||
		s.ExplicitLogoutPending || s.LogoutIdentityRemovalPending || len(s.ProcessCleanupScopes)+len(s.PendingCleanupLeases)+len(s.DeferredServeResets)+len(s.DeferredProcessCleanup) > 0
}

func readEvidence(root *store.Root, name string) ([]byte, string, error) {
	f, st, err := root.OpenFileVerifiedReadOnly(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	if st.Nlink != 1 || st.Size > 64<<20 {
		return nil, "", errLegacyEvidence
	}
	data, err := io.ReadAll(io.LimitReader(f, st.Size+1))
	if err != nil || int64(len(data)) != st.Size {
		return nil, "", errLegacyEvidence
	}
	return data, legacyStamp(st) + "/" + store.SHA256Hex(data), nil
}

func digestLegacy(v any) string {
	data, _ := store.CanonicalJSON(v)
	return store.SHA256Hex(data)
}

func inventoryLegacy(ctx context.Context, p store.Paths) (legacyInventory, error) {
	v := legacyInventory{files: map[string][]byte{}, config: store.DefaultTailscaleConfig()}
	if !filepath.IsAbs(p.StateDir) || !filepath.IsAbs(p.ConfigDir) || !filepath.IsAbs(p.RuntimeDir) {
		return v, errLegacyEvidence
	}
	state, err := p.PrecheckStateOwnerReadOnly()
	if err != nil {
		return v, err
	}
	if state != nil {
		state.Close()
	}
	state, err = store.OpenDiagnosticRoot(p.StateDir)
	if err != nil {
		return v, err
	}
	if state != nil {
		defer state.Close()
	}
	cfg, err := store.OpenDiagnosticRoot(p.ConfigDir)
	if err != nil {
		return v, err
	}
	if cfg != nil {
		defer cfg.Close()
	}
	ownership := map[string]string{}
	identities := map[string]string{}
	v.HomeDigest = digestLegacy([]any{p.ConfigDir, p.StateDir, p.RuntimeDir, os.Geteuid()})
	for _, name := range []string{store.TailscaleFile, store.RoutesFile, "pools.yaml"} {
		b, stamp, err := readEvidence(cfg, name)
		if err != nil {
			return v, err
		}
		if stamp != "" {
			v.files[name] = b
			ownership[name] = stamp
		}
	}
	if data, ok := v.files[store.TailscaleFile]; ok {
		v.configured = true
		if err := store.DecodeYAML(data, &v.config); err != nil {
			// Keep reporting known incompatible options and affected routes
			// even when the legacy document has additional unsupported fields.
			doc, parseErr := store.ParseYAML(data)
			if parseErr != nil || doc.Decode(&v.config) != nil {
				return v, errLegacyEvidence
			}
			v.invalidOptions = true
		}
	}
	if state != nil {
		names, err := state.ReadDirNames(".")
		if err != nil {
			return v, err
		}
		for _, name := range names {
			if name == store.GateStateFile || name == "tailscale" || name == "gate-events-pending.json" {
				continue
			}
			if strings.HasPrefix(name, "gate-") || strings.HasPrefix(name, "tailscale-") || strings.HasPrefix(name, "tailscaled.") {
				v.other = true
				ownership[name] = "unknown"
			}
		}
		publication, err := store.ReadRuntimeState(state, p.ConfigDir)
		if err != nil {
			return v, err
		}
		v.coreRunning = publication.CoreHealth != "stopped"
		if publication.UserspaceOutbound != nil {
			v.userspace = true
		}
		for _, entry := range publication.History {
			if entry.UserspaceOutbound != nil {
				v.snapshot = true
			}
		}
		if b, _, err := readEvidence(state, "core.json"); err != nil {
			return v, err
		} else if b != nil {
			var core struct {
				Native map[string]string `json:"loaded_tailscale_outbounds"`
			}
			if json.Unmarshal(b, &core) != nil {
				return v, errLegacyEvidence
			}
			if len(core.Native) != 0 {
				v.native = true
			}
		} else if v.coreRunning && v.configured {
			v.other = true
		}
		v.gate, v.gateExists, err = store.ReadGateRuntimeState(state)
		if err != nil {
			return v, err
		}
		_, stamp, err := readEvidence(state, store.GateStateFile)
		if err != nil || (stamp != "") != v.gateExists {
			return v, errLegacyEvidence
		}
		ownership[store.GateStateFile] = stamp
		if err := legacyTree(state, "tailscale", identities, 0); err != nil {
			return v, err
		}
		for name := range identities {
			switch {
			case name == "tailscale":
			case name == "tailscale/gate" || strings.HasPrefix(name, "tailscale/gate/"):
				v.userspace = true
			case name == "tailscale/egress" || strings.HasPrefix(name, "tailscale/egress/"):
				v.native = true
			default:
				v.other = true
			}
		}
		if len(identities) == 1 {
			v.other = true
		}
		dirs, err := state.ReadDirNames("snapshots")
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return v, err
		}
		for _, id := range dirs {
			if err := ctx.Err(); err != nil {
				return v, err
			}
			if strings.HasPrefix(id, ".") {
				continue
			}
			for _, leaf := range []string{"manifest.json", "mihomo.yaml"} {
				name := filepath.Join("snapshots", id, leaf)
				data, stamp, err := readEvidence(state, name)
				if err != nil || stamp == "" {
					return v, errLegacyEvidence
				}
				if leaf == "manifest.json" {
					var manifest store.RuntimeSnapshot
					if json.Unmarshal(data, &manifest) != nil {
						return v, errLegacyEvidence
					}
					v.snapshot = v.snapshot || len(manifest.TailscaleOutbounds) > 0
				} else {
					for _, marker := range []string{"100.64.0.0/10,DIRECT", "fd7a:115c:a1e0::/48,DIRECT", "DOMAIN-SUFFIX,ts.net,DIRECT", "hoopa-ts-", "type: tailscale", "type: \"tailscale\""} {
						if bytes.Contains(data, []byte(marker)) {
							v.snapshot = true
						}
					}
				}
				ownership[name] = stamp
			}
		}
	}
	for _, name := range []string{"tailscale-gate.sock", "daemon.sock", "control.sock", "core.sock", "mihomo.sock"} {
		_, err := os.Lstat(filepath.Join(p.RuntimeDir, name))
		if err == nil {
			v.socket = true
			if name == "tailscale-gate.sock" {
				v.userspace = true
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return v, err
		}
	}
	v.userspace = v.userspace || v.config.EffectiveMode() == "userspace" || v.gate.Mode == "userspace"
	v.IdentityDigest = digestLegacy([]any{identities, v.config.EffectiveMode(), v.config.Userspace.EffectiveIdentityMode(), v.config.Gate.HostSocket})
	v.OwnershipDigest = digestLegacy(ownership)
	return v, nil
}

// LegacyCleanBindings is shared with the transition writer. The caller must
// first positively verify the live config of each affected provider.
func LegacyCleanBindings(ctx context.Context, p store.Paths, verifiedHost, verifiedUserspace bool) (LegacyBindings, error) {
	v, err := inventoryLegacy(ctx, p)
	if err != nil || v.gateExists || v.socket || v.other || v.native || v.host() != verifiedHost || v.userspace != verifiedUserspace ||
		v.invalidOptions || v.config.Validate() != nil || len(v.config.ExtraMihomoOutbounds) > 0 {
		return LegacyBindings{}, errLegacyEvidence
	}
	present := true
	report := MigrationReport{LegacyPresent: &present}
	report.conversion(v, ScanOptions{})
	for _, b := range report.Blockers {
		if b.Code != "coexistence_choice_required" {
			return LegacyBindings{}, errLegacyEvidence
		}
	}
	return v.LegacyBindings, nil
}

// LegacyServeConfig models the complete Serve surface. Preserve opaque
// handlers during exact conditional removal in the transition release.
type LegacyServeConfig struct {
	TCP map[string]json.RawMessage `json:"TCP,omitempty"`
	Web map[string]struct {
		Handlers map[string]json.RawMessage `json:"Handlers"`
	} `json:"Web,omitempty"`
	AllowFunnel map[string]bool               `json:"AllowFunnel,omitempty"`
	Foreground  map[string]*LegacyServeConfig `json:"Foreground,omitempty"`
	Services    map[string]json.RawMessage    `json:"Services,omitempty"`
}

func (c LegacyServeConfig) Empty() bool {
	return len(c.TCP)+len(c.Web)+len(c.AllowFunnel)+len(c.Foreground)+len(c.Services) == 0
}
func (c LegacyServeConfig) valid() bool {
	validPort := func(raw string) bool {
		port, err := strconv.ParseUint(raw, 10, 16)
		return err == nil && port > 0 && strconv.Itoa(int(port)) == raw
	}
	validAddress := func(raw string) bool {
		host, port, err := net.SplitHostPort(raw)
		return err == nil && host != "" && validPort(port)
	}
	for port, b := range c.TCP {
		var handler struct {
			HTTP, HTTPS bool
			TCPForward  string
		}
		if !validPort(port) || json.Unmarshal(b, &handler) != nil || !handler.HTTP && !handler.HTTPS && handler.TCPForward == "" {
			return false
		}
	}
	for addr, web := range c.Web {
		if !validAddress(addr) || len(web.Handlers) == 0 {
			return false
		}
		for path, handler := range web.Handlers {
			if !strings.HasPrefix(path, "/") || len(handler) == 0 || handler[0] != '{' {
				return false
			}
		}
	}
	for addr := range c.AllowFunnel {
		if !validAddress(addr) {
			return false
		}
	}
	for _, fg := range c.Foreground {
		if fg == nil || len(fg.Foreground) > 0 || !fg.valid() {
			return false
		}
	}
	// Service identities are outside the legacy Gate ownership model.
	return len(c.Services) == 0
}

func (c LegacyServeConfig) Digest() string { return digestLegacy(c) }
func (c LegacyServeConfig) HasPort(port uint16) bool {
	key := strconv.Itoa(int(port))
	if _, ok := c.TCP[key]; ok {
		return true
	}
	matches := func(addr string) bool { _, p, err := net.SplitHostPort(addr); return err != nil || p == key }
	for addr := range c.Web {
		if matches(addr) {
			return true
		}
	}
	for addr, enabled := range c.AllowFunnel {
		if enabled && matches(addr) {
			return true
		}
	}
	for _, fg := range c.Foreground {
		if fg == nil || fg.HasPort(port) {
			return true
		}
	}
	return len(c.Services) > 0
}

type LegacyServeObservation struct {
	Config           LegacyServeConfig
	PeerDigest, ETag string
}

// DialLegacyServe verifies the Unix peer before any local API request. Host
// sockets may be owned by root or by the workspace user. A userspace peer
// additionally has to match the full recorded process identity.
func DialLegacyServe(ctx context.Context, socket string, proc *store.GateProcessIdentity) (*net.UnixConn, string, error) {
	var before, after unix.Stat_t
	if !filepath.IsAbs(socket) || unix.Lstat(socket, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return nil, "", errLegacyEvidence
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, "", errLegacyEvidence
	}
	c := conn.(*net.UnixConn)
	pid, uid, err := platform.UnixPeerCredentials(c)
	start, startErr := platform.ProcessStarttime(pid)
	if err != nil || startErr != nil || pid <= 0 || uid != int(before.Uid) || uid != 0 && uid != os.Geteuid() ||
		unix.Lstat(socket, &after) != nil || before.Dev != after.Dev || before.Ino != after.Ino {
		c.Close()
		return nil, "", errLegacyEvidence
	}
	if proc != nil {
		id := platform.NativeProcessIdentity(proc.PID, proc.UID, proc.BootID, proc.Starttime, proc.ExeDev, proc.ExeIno)
		if proc.Validate() != nil || pid != proc.PID || uid != proc.UID || start != proc.Starttime {
			c.Close()
			return nil, "", errLegacyEvidence
		}
		h, err := platform.OpenProcessHandle(id)
		if err != nil {
			c.Close()
			return nil, "", errLegacyEvidence
		}
		h.Close()
	}
	return c, digestLegacy([]any{pid, uid, start, before.Dev, before.Ino}), nil
}

func ReadLegacyServe(ctx context.Context, socket string, proc *store.GateProcessIdentity) (LegacyServeObservation, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var o LegacyServeObservation
	c, peer, err := DialLegacyServe(ctx, socket, proc)
	if err != nil {
		return o, err
	}
	defer c.Close()
	o.PeerDigest = peer
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(context.Context, string, string) (net.Conn, error) {
		return c, nil
	}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, LegacyServeURL, nil)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return o, errLegacyEvidence
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil || len(b) >= 4<<20 || resp.StatusCode != http.StatusOK {
		return o, errLegacyEvidence
	}
	o.ETag = resp.Header.Get("ETag")
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&o.Config) != nil || dec.Decode(new(any)) != io.EOF || !o.Config.valid() {
		return o, errLegacyEvidence
	}
	return o, nil
}

// LegacyReceiptOrigin binds the private receipt to this exact publication.
// Replacing it with the same bytes or restoring a copied receipt changes the stamp.
func LegacyReceiptOrigin(state *store.Root) (string, error) {
	_, stamp, err := readEvidence(state, LegacyReceiptFile)
	if err != nil || stamp == "" {
		return "", errLegacyEvidence
	}
	return store.SHA256Hex([]byte(stamp)), nil
}

func legacyProof(state *store.Root) (LegacyCleanupReceipt, bool, error) {
	var r LegacyCleanupReceipt
	b, stamp, err := readEvidence(state, LegacyReceiptFile)
	if err != nil {
		return r, true, err
	}
	origin, ref, err := readEvidence(state, LegacyOriginFile)
	if err != nil {
		return r, true, err
	}
	if stamp == "" && ref == "" {
		return r, false, nil
	}
	if stamp == "" || ref == "" || json.Unmarshal(b, &r) != nil {
		return r, true, errLegacyEvidence
	}
	canonical, _ := store.CanonicalJSON(r)
	if !bytes.Equal(canonical, b) || string(origin) != store.SHA256Hex([]byte(stamp)) || r.SchemaVersion != "v1" || !r.Sealed ||
		r.VerifiedAtUnixMS <= 0 || r.VerifiedAtUnixMS > time.Now().UnixMilli() || r.DaemonDigest != r.Daemon.Digest() ||
		!store.IsSHA256(r.ServeDigest) {
		return r, true, errLegacyEvidence
	}
	return r, true, nil
}

func legacyRetired(ctx context.Context, p store.Paths, v legacyInventory, r LegacyCleanupReceipt) bool {
	if v.invalidOptions || v.coreRunning || v.LegacyBindings != r.LegacyBindings || v.gateExists || v.socket || v.other || v.native || !r.Daemon.Exited(ctx) ||
		r.Core != nil && !r.Core.Exited(ctx) {
		return false
	}
	for _, path := range []string{filepath.Join(p.RuntimeDir, store.DaemonDiscoveryFile), filepath.Join(p.StateDir, "core.json"), filepath.Join(p.StateDir, LegacyMaintenanceFile)} {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			return false
		}
	}
	if !v.host() && (r.HostPeerDigest != "" || r.ServeDigest != (LegacyServeConfig{}).Digest()) {
		return false
	}
	return true
}
