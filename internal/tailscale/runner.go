package tailscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/store"
)

const (
	maxCLIOutputBytes      = 4 << 20
	defaultCLITimeout      = 15 * time.Second
	defaultNetcheckTimeout = 10 * time.Second
)

// Runner invokes the official, unmodified tailscale CLI binary with a strict
// allowlisted environment, explicit --socket binding, bounded output reads,
// and secret redaction on every diagnostic error.
type Runner struct {
	Paths        store.Paths
	Binary       string
	SocketPath   string
	HomeDir      string
	Secrets      []string
	ProviderMode string // Empty retains the default host CLI behavior.
}

// Provider output is untrusted and may contain credentials that Hoopa has
// never read. Export only fixed diagnostic categories and the exit status.
type providerCommandError struct {
	operation    string
	category     string
	exitCode     int
	loginURLHash string
}

func (e *providerCommandError) Error() string {
	return fmt.Sprintf("tailscale %s failed (%s, exit %d)", e.operation, e.category, e.exitCode)
}

type UpOptions struct {
	Hostname         string
	ControlURL       string
	AuthKeyFile      string
	ExitNode         string
	ExitNodeAllowLAN bool
	AcceptRoutes     bool
	Timeout          time.Duration
}

type RawStatus struct {
	Version        string              `json:"Version"`
	BackendState   string              `json:"BackendState"`
	AuthURL        string              `json:"AuthURL"`
	TailscaleIPs   []string            `json:"TailscaleIPs"`
	Self           *RawPeer            `json:"Self"`
	Peer           map[string]*RawPeer `json:"Peer"`
	Health         []string            `json:"Health"`
	CurrentTailnet *RawTailnetInfo     `json:"CurrentTailnet"`
	ExitNodeStatus *RawExitNodeStatus  `json:"ExitNodeStatus"`
}

type RawTailnetInfo struct {
	Name            string `json:"Name"`
	MagicDNSSuffix  string `json:"MagicDNSSuffix"`
	MagicDNSEnabled bool   `json:"MagicDNSEnabled"`
}

type RawExitNodeStatus struct {
	ID           string   `json:"ID"`
	Online       bool     `json:"Online"`
	TailscaleIPs []string `json:"TailscaleIPs"`
}

type RawPeer struct {
	ID             string   `json:"ID"`
	HostName       string   `json:"HostName"`
	DNSName        string   `json:"DNSName"`
	TailscaleIPs   []string `json:"TailscaleIPs"`
	CurAddr        string   `json:"CurAddr"`
	Relay          string   `json:"Relay"`
	PeerRelay      string   `json:"PeerRelay"`
	AllowedIPs     []string `json:"AllowedIPs"`
	Online         bool     `json:"Online"`
	Active         bool     `json:"Active"`
	RxBytes        int64    `json:"RxBytes"`
	TxBytes        int64    `json:"TxBytes"`
	ExitNode       bool     `json:"ExitNode"`
	ExitNodeOption bool     `json:"ExitNodeOption"`
}

type RawNetcheck struct {
	UDP                   *bool              `json:"UDP"`
	IPv4                  *bool              `json:"IPv4"`
	IPv6                  *bool              `json:"IPv6"`
	MappingVariesByDestIP *bool              `json:"MappingVariesByDestIP"`
	HairPinning           *bool              `json:"HairPinning"`
	CaptivePortal         *bool              `json:"CaptivePortal"`
	PreferredDERP         int                `json:"PreferredDERP"`
	RegionLatency         map[string]float64 `json:"RegionLatency"`
	RegionV4Latency       map[string]float64 `json:"RegionV4Latency"`
	RegionV6Latency       map[string]float64 `json:"RegionV6Latency"`
}

type RawServeConfig struct {
	TCP         map[string]RawTCPPortHandler `json:"TCP"`
	Web         map[string]RawWebServer      `json:"Web"`
	AllowFunnel map[string]bool              `json:"AllowFunnel"`
	Foreground  map[string]*RawServeConfig   `json:"Foreground"`
}

type RawTCPPortHandler struct {
	HTTPS        bool   `json:"HTTPS"`
	HTTP         bool   `json:"HTTP"`
	TCPForward   string `json:"TCPForward"`
	TerminateTLS string `json:"TerminateTLS"`
}

type RawWebServer struct {
	Handlers map[string]RawHTTPHandler `json:"Handlers"`
}

type RawHTTPHandler struct {
	Proxy string `json:"Proxy"`
	Path  string `json:"Path"`
	Text  string `json:"Text"`
}

func (r Runner) binaryPath() (string, error) {
	bin := r.Binary
	if strings.TrimSpace(bin) == "" {
		bin = store.DefaultTailscaleBinary
	}
	resolved, err := binselect.ResolveForLaunch(r.Paths, "tailscale", bin)
	if err != nil {
		if r.ProviderMode == "userspace" && (errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)) {
			return "", userspacePermissionError()
		}
		return "", store.ControlError("tailscale_binary_missing",
			"official tailscale executable unavailable", nil)
	}
	return resolved, nil
}

func (r Runner) run(ctx context.Context, timeout time.Duration, args ...string) ([]byte, []byte, error) {
	resolved, err := r.binaryPath()
	if err != nil {
		return nil, nil, err
	}
	if timeout <= 0 {
		timeout = defaultCLITimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	fullArgs := append([]string{"--socket=" + r.SocketPath}, args...)
	cmd := exec.CommandContext(runCtx, resolved, fullArgs...)
	cmd.Env = BuildTailscaleChildEnv(r.HomeDir, "")

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		if r.ProviderMode == "userspace" && (errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)) {
			return nil, nil, userspacePermissionError()
		}
		return nil, nil, fmt.Errorf("start tailscale CLI: %s", store.Redact(err.Error(), r.Secrets...))
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	outDone := make(chan error, 1)
	go func() {
		_, cpErr := io.Copy(&stdoutBuf, io.LimitReader(stdoutPipe, maxCLIOutputBytes+1))
		outDone <- cpErr
	}()
	_, _ = io.Copy(&stderrBuf, io.LimitReader(stderrPipe, maxCLIOutputBytes+1))
	<-outDone
	waitErr := cmd.Wait()

	if stdoutBuf.Len() > maxCLIOutputBytes {
		return nil, nil, fmt.Errorf("tailscale CLI stdout exceeded %d bytes cap", maxCLIOutputBytes)
	}
	command := firstArg(args)
	checkFullOutput := command == "up" || (len(args) == 2 && command == "serve" && args[1] == "reset")
	if checkFullOutput && stderrBuf.Len() > maxCLIOutputBytes {
		return nil, nil, fmt.Errorf("tailscale CLI stderr exceeded %d bytes cap", maxCLIOutputBytes)
	}
	if err := runCtx.Err(); err != nil {
		return nil, nil, fmt.Errorf("tailscale %s: %w", command, err)
	}
	if waitErr != nil {
		msg := strings.TrimSpace(stderrBuf.String())
		stdoutText := strings.TrimSpace(stdoutBuf.String())
		if msg == "" {
			msg = stdoutText
		} else if checkFullOutput && stdoutText != "" {
			// Include both streams when callers classify the entire output.
			msg += "\n" + stdoutText
		}
		if r.ProviderMode == "userspace" && (isPermissionError(msg) || isPermissionError(stdoutText)) {
			return stdoutBuf.Bytes(), stderrBuf.Bytes(), userspacePermissionError()
		}
		if (r.ProviderMode == "" || r.ProviderMode == "host") && isOperatorPermissionError(msg) {
			return stdoutBuf.Bytes(), stderrBuf.Bytes(), store.ControlError("tailscale_operator_required",
				"permission denied on host tailscaled socket; run `sudo tailscale set --operator=$USER` or switch config/tailscale.yaml to mode: userspace",
				map[string]any{"hint": "sudo tailscale set --operator=$USER"})
		}
		failure := &providerCommandError{operation: command, category: "command_failed", exitCode: -1}
		var exit *exec.ExitError
		if errors.As(waitErr, &exit) {
			failure.exitCode = exit.ExitCode()
		}
		switch {
		case command == "up":
			if hash, valid := interactiveLoginPrompt(msg); valid {
				failure.category, failure.loginURLHash = "auth_required", hash
			}
		case len(args) == 2 && command == "serve" && args[1] == "reset":
			failure.category = "serve_reset_failed"
		case command == "serve" && isHTTPSCertsDisabledError(msg):
			failure.category = "https_certs_disabled"
		case command == "serve" && args[len(args)-1] == "off":
			failure.category = "serve_remove_failed"
		case strings.Contains(strings.ToLower(msg), "failed to connect to local tailscaled"):
			failure.category = "socket_unreachable"
		}
		return stdoutBuf.Bytes(), stderrBuf.Bytes(), failure
	}
	return stdoutBuf.Bytes(), stderrBuf.Bytes(), nil
}

func interactiveLoginPrompt(output string) (string, bool) {
	const prompt = "To authenticate, visit:"
	const waitMessage = `timeout waiting for Tailscale service to enter a Running state; check health with "tailscale status"`
	var hash string
	var sawPrompt bool
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "", line == waitMessage:
			continue
		case line == prompt:
			sawPrompt = true
			continue
		case strings.HasPrefix(line, prompt+" "):
			sawPrompt = true
			line = strings.TrimSpace(strings.TrimPrefix(line, prompt))
		}
		if !strings.HasPrefix(line, "https://") && !strings.HasPrefix(line, "http://") {
			return "", false
		}
		value := store.SHA256Hex([]byte(line))
		if hash != "" && value != hash {
			return "", false
		}
		hash = value
	}
	return hash, sawPrompt
}

func firstArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

func isOperatorPermissionError(msg string) bool {
	lower := strings.ToLower(msg)
	return isPermissionError(lower) || strings.Contains(lower, "must be root") || strings.Contains(lower, "--operator")
}

func isPermissionError(msg string) bool {
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "access denied") || strings.Contains(lower, "permission denied") || strings.Contains(lower, "operation not permitted") {
		return true
	}
	return slices.ContainsFunc(strings.FieldsFunc(lower, func(r rune) bool { return r < 'a' || r > 'z' }), func(word string) bool {
		return word == "eacces" || word == "eperm"
	})
}

func userspacePermissionError() *store.ErrorInfo {
	return store.ControlError("tailscale_userspace_permission_denied",
		"Permission denied in userspace Tailscale. Check ownership and permissions of the private state directory (0700), private Unix socket (0600), and tailscaled and tailscale binaries.", nil)
}

func isHTTPSCertsDisabledError(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "https") &&
		(strings.Contains(lower, "not enabled") || strings.Contains(lower, "enable https") || strings.Contains(lower, "certificate"))
}

func (r Runner) StatusJSON(ctx context.Context) (*RawStatus, error) {
	out, _, err := r.run(ctx, defaultCLITimeout, "status", "--json")
	if err != nil {
		return nil, err
	}
	var st RawStatus
	if err := json.Unmarshal(out, &st); err != nil {
		return nil, fmt.Errorf("parse tailscale status --json: %v", err)
	}
	return &st, nil
}

func (r Runner) NetcheckJSON(ctx context.Context, timeout time.Duration) (*RawNetcheck, error) {
	if timeout <= 0 {
		timeout = defaultNetcheckTimeout
	}
	out, _, err := r.run(ctx, timeout, "netcheck", "--format=json")
	if err != nil {
		return nil, err
	}
	var nc RawNetcheck
	if err := json.Unmarshal(out, &nc); err != nil {
		return nil, fmt.Errorf("parse tailscale netcheck --format=json: %v", err)
	}
	return &nc, nil
}

func (r Runner) ServeStatusJSON(ctx context.Context) (*RawServeConfig, error) {
	out, _, err := r.run(ctx, defaultCLITimeout, "serve", "status", "--json")
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) || bytes.Equal(trimmed, []byte("null")) {
		return &RawServeConfig{}, nil
	}
	var cfg RawServeConfig
	if err := json.Unmarshal(trimmed, &cfg); err != nil {
		return nil, fmt.Errorf("parse tailscale serve status --json: %v", err)
	}
	return &cfg, nil
}

func (r Runner) Up(ctx context.Context, opts UpOptions) error {
	return r.up(ctx, opts, nil)
}

func (r Runner) up(ctx context.Context, opts UpOptions, redactKey func(string)) error {
	args := []string{"up", "--reset"}
	if opts.Hostname != "" {
		args = append(args, "--hostname="+opts.Hostname)
	}
	if opts.ControlURL != "" {
		args = append(args, "--login-server="+opts.ControlURL)
	}
	if opts.AuthKeyFile != "" {
		key, err := store.ReadTailscaleAuthKeyFile(opts.AuthKeyFile)
		if err != nil {
			return store.ControlError("validation_failed", err.Error(), nil)
		}
		r.Secrets = append(append([]string(nil), r.Secrets...), key)
		if redactKey != nil {
			redactKey(key)
		}
		// Pass file:<abs-path> so secret bytes never enter process argv.
		args = append(args, "--auth-key=file:"+opts.AuthKeyFile)
	}
	args = append(args, fmt.Sprintf("--accept-routes=%t", opts.AcceptRoutes), "--exit-node="+opts.ExitNode,
		fmt.Sprintf("--exit-node-allow-lan-access=%t", opts.ExitNodeAllowLAN))
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	args = append(args, fmt.Sprintf("--timeout=%ds", max(1, int(timeout.Seconds()))))
	_, _, err := r.run(ctx, timeout+5*time.Second, args...)
	return err
}

func (r Runner) ServeAdd(ctx context.Context, lease store.GateLease) error {
	args := []string{"serve", "--bg", "--yes"}
	switch lease.Proto {
	case "https":
		args = append(args, "--https="+strconv.Itoa(int(lease.Port)))
		if lease.Path != "" && lease.Path != "/" {
			args = append(args, "--set-path="+lease.Path)
		}
		args = append(args, lease.Target)
	case "http":
		args = append(args, "--http="+strconv.Itoa(int(lease.Port)))
		if lease.Path != "" && lease.Path != "/" {
			args = append(args, "--set-path="+lease.Path)
		}
		args = append(args, lease.Target)
	case "tcp":
		args = append(args, "--tcp="+strconv.Itoa(int(lease.Port)), "tcp://"+lease.Target)
	default:
		return fmt.Errorf("unsupported gate protocol %q", lease.Proto)
	}
	_, _, err := r.run(ctx, defaultCLITimeout, args...)
	if err != nil {
		var ctrlErr *store.ErrorInfo
		if errors.As(err, &ctrlErr) {
			return err
		}
		var failure *providerCommandError
		if lease.Proto == "https" && errors.As(err, &failure) && failure.category == "https_certs_disabled" {
			return fmt.Errorf("%w (hint: HTTPS Certificates may be disabled on this tailnet; retry with --proto http, which remains WireGuard-encrypted over Tailnet, or enable HTTPS Certificates in your Tailnet Admin Console)", err)
		}
		return err
	}
	return nil
}

func (r Runner) ServeRemove(ctx context.Context, lease store.GateLease) error {
	args := []string{"serve"}
	switch lease.Proto {
	case "https":
		args = append(args, "--https="+strconv.Itoa(int(lease.Port)))
		args = append(args, "--set-path="+lease.Path)
		args = append(args, "off")
	case "http":
		args = append(args, "--http="+strconv.Itoa(int(lease.Port)))
		args = append(args, "--set-path="+lease.Path)
		args = append(args, "off")
	case "tcp":
		args = append(args, "--tcp="+strconv.Itoa(int(lease.Port)), "off")
	default:
		return fmt.Errorf("unsupported gate protocol %q", lease.Proto)
	}
	_, _, err := r.run(ctx, defaultCLITimeout, args...)
	return err
}

// ServeReset MUST ONLY be called in isolated mode: userspace (never mode: host).
func (r Runner) ServeReset(ctx context.Context) error {
	return r.serveReset(ctx, true)
}

// An unauthenticated persistent node can still hold Serve configuration.
func (r Runner) serveReset(ctx context.Context, allowUnauthenticated bool) error {
	out, stderr, err := r.run(ctx, defaultCLITimeout, "serve", "reset")
	if err == nil {
		return nil
	}
	var failure *providerCommandError
	if errors.As(err, &failure) && failure.category == "serve_reset_failed" {
		// An exact match after trimming requires one non-empty line across both streams.
		switch strings.TrimSpace(string(stderr) + "\n" + string(out)) {
		case "empty serve config", "no serve config":
			return nil
		case "not logged in", "NeedsLogin", "sending serve config: updating config: netMap is nil":
			if allowUnauthenticated {
				return nil
			}
		}
	}
	return err
}

func normalizeServePath(p string) string {
	if p == "/" {
		return p
	}
	return strings.TrimRight(p, "/")
}

// Down MUST ONLY be called in isolated mode: userspace (never mode: host).
func (r Runner) Down(ctx context.Context) error {
	_, _, err := r.run(ctx, defaultCLITimeout, "down")
	return err
}

// Logout MUST ONLY be called in isolated mode: userspace (never mode: host).
func (r Runner) Logout(ctx context.Context) error {
	_, _, err := r.run(ctx, defaultCLITimeout, "logout")
	return err
}

// HasHostServeConflict reports whether the requested port is public or a
// non-Hoopa Serve rule occupies the requested port/protocol/path.
func HasHostServeConflict(raw *RawServeConfig, lease store.GateLease, owned map[string]store.GateLease) bool {
	if raw == nil {
		return false
	}
	// Funnel applies to a whole port, including any new paths on that port.
	for hostPort, enabled := range raw.AllowFunnel {
		if enabled && serveHostPortMatches(hostPort, lease.Port) {
			return true
		}
	}
	for _, foreground := range raw.Foreground {
		if HasHostServeConflict(foreground, lease, nil) {
			return true
		}
	}

	if tcpHandler, exists := raw.TCP[strconv.Itoa(int(lease.Port))]; exists {
		if tcpHandler.TerminateTLS != "" {
			return true
		}
		switch lease.Proto {
		case "tcp":
			if tcpHandler.HTTPS || tcpHandler.HTTP || tcpHandler.TCPForward == "" || !ownsHostServeMapping(raw, lease, owned) {
				return true
			}
		case "https":
			if !tcpHandler.HTTPS || tcpHandler.HTTP || tcpHandler.TCPForward != "" {
				return true
			}
		case "http":
			if !tcpHandler.HTTP || tcpHandler.HTTPS || tcpHandler.TCPForward != "" {
				return true
			}
		}
	}

	path := normalizeServePath(lease.Path)
	for hostPort, web := range raw.Web {
		if !serveHostPortMatches(hostPort, lease.Port) {
			continue
		}
		for handlerPath := range web.Handlers {
			if lease.Proto == "tcp" {
				return true
			}
			if normalizeServePath(handlerPath) == path {
				return !ownsHostServeMapping(raw, lease, owned)
			}
		}
	}
	return false
}

func serveHostPortMatches(hostPort string, port uint16) bool {
	_, rawPort, err := net.SplitHostPort(hostPort)
	if err != nil {
		return false
	}
	parsed, err := strconv.ParseUint(rawPort, 10, 16)
	return err == nil && uint16(parsed) == port
}

func ownsHostServeMapping(raw *RawServeConfig, lease store.GateLease, owned map[string]store.GateLease) bool {
	for _, existing := range owned {
		if existing.Proto == lease.Proto && existing.Port == lease.Port && normalizeServePath(existing.Path) == normalizeServePath(lease.Path) {
			if _, ok := hostServeOwnsLease(raw, existing); ok {
				return true
			}
		}
	}
	return false
}
