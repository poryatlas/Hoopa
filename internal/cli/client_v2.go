package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

var (
	// ErrDaemonAbsentOrDead is the ONLY cause on which v0.2 read-only commands
	// may fall back automatically to <state>/telemetry-ro.db.
	ErrDaemonAbsentOrDead = errors.New("daemon absent or dead")
	// ErrDaemonLiveRefused indicates daemon.json names a verified live process
	// whose TCP listener refused or failed the dial (exit 1; NEVER falls back).
	ErrDaemonLiveRefused = errors.New("daemon live connection refused")
	// ErrPeerIdentityMismatch indicates live process or TCP peer verification failed against the
	// recorded daemon identity (exit 5; NEVER falls back).
	ErrPeerIdentityMismatch = errors.New("daemon peer identity mismatch")
	// ErrUnauthorized indicates the daemon rejected the bearer token with HTTP 401
	// (exit 5; NEVER falls back).
	ErrUnauthorized = errors.New("daemon unauthorized")
	// ErrCorruptDiscovery indicates runtime/daemon.json exists but is corrupt,
	// malformed, fails schema validation, or fails security checks (exit 1; NEVER falls back).
	ErrCorruptDiscovery = errors.New("corrupt daemon discovery")
)

func (a App) readControlDiscoveryV2(paths store.Paths) (store.DaemonDiscovery, error) {
	// Zero-write read-only runtime root check.
	root, err := store.OpenRootReadOnly(paths.RuntimeDir)
	if errors.Is(err, fs.ErrNotExist) {
		return store.DaemonDiscovery{}, ErrDaemonAbsentOrDead
	}
	if err != nil {
		return store.DaemonDiscovery{}, fmt.Errorf("%w: %v", ErrCorruptDiscovery, err)
	}
	defer root.Close()

	discovery, err := store.ReadDaemonDiscovery(root)
	if errors.Is(err, fs.ErrNotExist) {
		return store.DaemonDiscovery{}, ErrDaemonAbsentOrDead
	}
	if err != nil {
		return store.DaemonDiscovery{}, fmt.Errorf("%w: %v", ErrCorruptDiscovery, err)
	}
	if err := discovery.Validate(); err != nil {
		return store.DaemonDiscovery{}, fmt.Errorf("%w: %v", ErrCorruptDiscovery, err)
	}
	if discovery.ConfigDir == "" || discovery.StateDir == "" || discovery.StartedAt.IsZero() {
		return store.DaemonDiscovery{}, fmt.Errorf("%w: missing workspace paths or start timestamp", ErrCorruptDiscovery)
	}
	if discovery.ConfigDir != paths.ConfigDir || discovery.StateDir != paths.StateDir {
		return store.DaemonDiscovery{}, store.ControlError("validation_failed",
			"Daemon discovery belongs to a different config or state directory",
			map[string]any{"reason": "config_dir_mismatch"})
	}
	listen, err := store.ParseLoopbackAddrPort(discovery.Listen)
	if err != nil {
		return store.DaemonDiscovery{}, fmt.Errorf("%w: %v", ErrCorruptDiscovery, err)
	}
	discovery.Listen = listen.String()
	return discovery, nil
}

// openControlClientV2 enforces pre-RPC workspace binding (zero-write) and
// preserves the exact typed failure cause so v0.2 read-only commands fall back
// to disk ONLY on ErrDaemonAbsentOrDead while never masking auth, peer, live
// refusal, workspace-binding, or corrupt-discovery errors.
func (a App) openControlClientV2(paths store.Paths) (*controlClient, error) {
	return a.openReadClient(paths, false)
}

// Doctor treats a mismatched discovery UID as a local binding error, before
// inspecting the named process. Existing v2 commands prioritize live identity.
func (a App) openReadClient(paths store.Paths, requireLocalUID bool) (*controlClient, error) {
	// Pre-RPC bidirectional config<->state ownership binding check (zero writes,
	// accepts 0700 or 0500 dirs) matching v0.1 exit 3 semantics.
	stateRO, err := paths.PrecheckStateOwnerReadOnly()
	if err != nil {
		return nil, store.ControlError("validation_failed", err.Error(), map[string]any{"reason": "config_dir_mismatch"})
	}
	if stateRO != nil {
		_ = stateRO.Close()
	}

	discovery, err := a.readControlDiscoveryV2(paths)
	if err != nil {
		return nil, err
	}

	if requireLocalUID && discovery.UID != os.Geteuid() {
		return nil, store.ControlError("validation_failed", "Daemon discovery has a different user identity", map[string]any{"reason": "uid_mismatch"})
	}
	identity := discoveryIdentity(discovery)
	var pidErr error
	if a.OpenDaemonPidfd != nil {
		var fd int
		fd, pidErr = a.OpenDaemonPidfd(identity)
		if pidErr == nil && fd >= 0 {
			_ = unix.Close(fd)
		}
	} else {
		var h *platform.ProcessHandle
		h, pidErr = platform.OpenProcessHandle(identity)
		if pidErr == nil {
			_ = h.Close()
		}
	}
	if errors.Is(pidErr, platform.ErrLiveProcessIdentityMismatch) {
		return nil, fmt.Errorf("%w: %w", ErrPeerIdentityMismatch, pidErr)
	}
	if discovery.UID != os.Geteuid() {
		return nil, store.ControlError("validation_failed",
			"Daemon discovery has a different user identity",
			map[string]any{"reason": "uid_mismatch"})
	}
	if pidErr != nil {
		if core.IsStaleProcess(pidErr) {
			return nil, ErrDaemonAbsentOrDead
		}
		return nil, fmt.Errorf("%w: %v", ErrPeerIdentityMismatch, pidErr)
	}

	verify := a.PeerVerify
	if verify == nil {
		verify = platform.VerifyTCPPeer
	}
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: nil, DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, target string) (net.Conn, error) {
				if network != "tcp" || target != discovery.Listen {
					return nil, fmt.Errorf("%w: unexpected target %s", ErrDaemonLiveRefused, target)
				}
				conn, err := dialer.DialContext(ctx, network, target)
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrDaemonLiveRefused, err)
				}
				if err := verify(ctx, conn, identity); err != nil {
					_ = conn.Close()
					return nil, fmt.Errorf("%w: %v", ErrPeerIdentityMismatch, err)
				}
				return conn, nil
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("daemon redirect rejected")
		},
	}
	return &controlClient{discovery: discovery, identity: identity, client: client}, nil
}

func (c *controlClient) callV2(ctx context.Context, method, path string, input any) (json.RawMessage, error) {
	reply, err := c.request(ctx, method, path, input)
	if err != nil {
		return nil, err
	}
	defer reply.Body.Close()
	data, err := readControlReply(ctx, reply)
	if err != nil {
		var info *store.ErrorInfo
		if errors.As(err, &info) && info.Code == "unauthorized" {
			return nil, fmt.Errorf("%w: %w", ErrUnauthorized, info)
		}
		return nil, err
	}
	return data, nil
}

// CallV2WithFallback executes a v0.2 read-only query. When offline is true, it
// skips the daemon entirely and calls offlineFn directly (zero writes). When
// offline is false, it attempts the authenticated daemon endpoint first and
// invokes offlineFn ONLY on ErrDaemonAbsentOrDead; all other causes
// (ErrDaemonLiveRefused, ErrCorruptDiscovery, ErrPeerIdentityMismatch,
// ErrUnauthorized, pre-RPC config_dir mismatch) surface immediately.
func (a App) CallV2WithFallback(
	ctx context.Context,
	paths store.Paths,
	offline bool,
	method, path string,
	offlineFn func(context.Context) (json.RawMessage, error),
) (json.RawMessage, error) {
	if offline {
		return offlineFn(ctx)
	}
	client, err := a.openControlClientV2(paths)
	if err != nil {
		if errors.Is(err, ErrDaemonAbsentOrDead) {
			return offlineFn(ctx)
		}
		return nil, err
	}
	return client.callV2(ctx, method, path, nil)
}

// CallV2LiveOnly executes a live-only v0.2 daemon RPC. Passing offline=true
// fails immediately with exit 2; daemon absence maps to exit 4; all other
// typed causes preserve their exact exit codes.
func (a App) CallV2LiveOnly(
	ctx context.Context,
	paths store.Paths,
	offline bool,
	method, path string,
	input any,
) (json.RawMessage, error) {
	if offline {
		return nil, &store.ErrorInfo{
			Code:     "invalid_request",
			Message:  "--offline is not supported on this live-only command",
			ExitCode: ExitUsage,
		}
	}
	client, err := a.openControlClientV2(paths)
	if err != nil {
		if errors.Is(err, ErrDaemonAbsentOrDead) {
			return nil, daemonOffline()
		}
		return nil, err
	}
	return client.callV2(ctx, method, path, input)
}

// Ring has an independent v2 envelope. A pending login or ingress operation
// returns 202. A synchronously created TCP Gate returns 201.
// Preserve daemon-provided exit codes and uint64 generation values.
func (c *controlClient) callRing(ctx context.Context, op string, input any) (json.RawMessage, error) {
	baseOp, _, _ := strings.Cut(op, "?")
	method := http.MethodPost
	switch baseOp {
	case "status", "inbound/list", "audit", "relay/status", "peers", "history", "logs",
		"config/plan", "services/plan", "services/status", "services/list", "operations/status":
		method = http.MethodGet
	case "mode", "capabilities":
		method = http.MethodPut
	}
	if method != http.MethodGet {
		switch body := input.(type) {
		case nil:
			input = map[string]any{"request_id": newRingRequestID()}
		case map[string]any:
			if id, ok := body["request_id"].(string); !ok || id == "" {
				cloned := make(map[string]any, len(body)+1)
				for k, v := range body {
					cloned[k] = v
				}
				cloned["request_id"] = newRingRequestID()
				input = cloned
			}
		}
	}
	res, err := c.request(ctx, method, "/v2/ring/"+op, input)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var e struct {
		Version string           `json:"schema_version"`
		OK      bool             `json:"ok"`
		Data    json.RawMessage  `json:"data"`
		Error   *store.ErrorInfo `json:"error"`
	}
	dec := json.NewDecoder(io.LimitReader(res.Body, 1<<20))
	dec.UseNumber()
	invalid := errors.New("invalid Ring response")
	if dec.Decode(&e) != nil || dec.Decode(new(any)) != io.EOF || e.Version != "v2" {
		return nil, invalid
	}
	if !e.OK && e.Error != nil && e.Error.Code != "" && e.Error.ExitCode > 0 && res.StatusCode >= 400 {
		return nil, e.Error
	}
	async := baseOp == "login" || baseOp == "inbound/open" || baseOp == "services/enable" || baseOp == "services/resume"
	okStatus := res.StatusCode == http.StatusOK ||
		(async && res.StatusCode == http.StatusAccepted) ||
		(baseOp == "inbound/open" && res.StatusCode == http.StatusCreated)
	if !e.OK || e.Error != nil || len(e.Data) == 0 || e.Data[0] != '{' || !okStatus {
		return nil, invalid
	}
	if res.StatusCode == http.StatusAccepted && baseOp != "login" {
		var op struct {
			ID    string `json:"operation_id"`
			State string `json:"state"`
		}
		if json.Unmarshal(e.Data, &op) != nil || !validRingOperationID.MatchString(op.ID) || op.State != "pending" && op.State != "provisioning" {
			return nil, invalid
		}
	}
	return e.Data, nil
}

// openRingWatch initiates an authenticated NDJSON streaming GET /v2/ring/watch
// request. Initial errors are decoded from the standard v2 JSON error envelope.
func (c *controlClient) openRingWatch(ctx context.Context, peer, since string) (*http.Response, error) {
	q := url.Values{}
	if peer != "" {
		q.Set("peer", peer)
	}
	if since != "" {
		q.Set("since", since)
	}
	path := "/v2/ring/watch"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	res, err := c.request(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		defer res.Body.Close()
		var e struct {
			Version string           `json:"schema_version"`
			OK      bool             `json:"ok"`
			Error   *store.ErrorInfo `json:"error"`
		}
		dec := json.NewDecoder(io.LimitReader(res.Body, 64<<10))
		dec.UseNumber()
		if dec.Decode(&e) == nil && e.Version == "v2" && !e.OK && e.Error != nil && e.Error.Code != "" && e.Error.ExitCode > 0 {
			return nil, e.Error
		}
		return nil, errors.New("invalid Ring watch response")
	}
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-ndjson") {
		_ = res.Body.Close()
		return nil, errors.New("unexpected Ring watch content type")
	}
	return res, nil
}
