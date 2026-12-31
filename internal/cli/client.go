package cli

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
	"os/signal"
	"syscall"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

type PeerVerifyFunc = core.PeerVerifyFunc
type WaitProcessExitFunc func(context.Context, int) error

type controlClient struct {
	discovery store.DaemonDiscovery
	identity  platform.ProcessIdentity
	client    *http.Client
}

func daemonOffline() *store.ErrorInfo {
	return store.ControlError("daemon_offline", "The Hoopa daemon is offline", nil)
}

func readControlDiscovery(paths store.Paths) (store.DaemonDiscovery, error) {
	root, err := paths.OpenRuntime(false)
	if err != nil {
		return store.DaemonDiscovery{}, err
	}
	defer root.Close()
	discovery, err := store.ReadDaemonDiscovery(root)
	if err != nil {
		return store.DaemonDiscovery{}, err
	}
	if discovery.ConfigDir != paths.ConfigDir || discovery.StateDir != paths.StateDir {
		return store.DaemonDiscovery{}, store.ControlError("validation_failed", "Daemon discovery belongs to a different config or state directory", nil)
	}
	if err := discovery.Validate(); err != nil {
		return store.DaemonDiscovery{}, err
	}
	if discovery.UID != os.Geteuid() {
		return store.DaemonDiscovery{}, store.ControlError("validation_failed", "Daemon discovery has a different user identity", nil)
	}
	listen, _ := store.ParseLoopbackAddrPort(discovery.Listen)
	discovery.Listen = listen.String()
	return discovery, nil
}

func discoveryIdentity(discovery store.DaemonDiscovery) platform.ProcessIdentity {
	return platform.ProcessIdentity{
		Platform: store.ProcessPlatform(discovery.Platform),
		CoreIdentity: route.CoreIdentity{
			BootSession: discovery.BootSession, StartTime: discovery.StartTime,
			BootID: discovery.BootID, PID: discovery.PID, Starttime: discovery.Starttime,
		},
		UID: discovery.UID, ExeDev: discovery.ExeDev, ExeIno: discovery.ExeIno,
	}
}

// EffectiveDaemonListen returns the override from a verified live daemon.
func EffectiveDaemonListen(paths store.Paths) (string, error) {
	discovery, err := readControlDiscovery(paths)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	fd, err := platform.OpenProcessHandle(discoveryIdentity(discovery))
	if core.IsStaleProcess(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	fd.Close()
	return discovery.Listen, nil
}

func (a App) openControlClient(paths store.Paths) (*controlClient, error) {
	discovery, err := readControlDiscovery(paths)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, daemonOffline()
	}
	if err != nil {
		return nil, err
	}
	identity := discoveryIdentity(discovery)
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
					return nil, daemonOffline()
				}
				conn, err := dialer.DialContext(ctx, network, target)
				if err != nil {
					return nil, daemonOffline()
				}
				if err := verify(ctx, conn, identity); err != nil {
					conn.Close()
					return nil, daemonOffline()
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

func (c *controlClient) call(ctx context.Context, method, path string, input any) (json.RawMessage, error) {
	reply, err := c.request(ctx, method, path, input)
	if err != nil {
		return nil, err
	}
	defer reply.Body.Close()
	return readControlReply(ctx, reply)
}

func (c *controlClient) request(ctx context.Context, method, path string, input any) (*http.Response, error) {
	var body io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(data)
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://"+c.discovery.Listen+path, body)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+c.discovery.Token)
	if input != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	reply, err := c.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var offline *store.ErrorInfo
		if errors.As(err, &offline) {
			return nil, offline
		}
		return nil, fmt.Errorf("daemon request failed: %w", err)
	}
	return reply, nil
}

func readControlReply(ctx context.Context, reply *http.Response) (json.RawMessage, error) {
	var envelope struct {
		Schema string           `json:"schema_version"`
		OK     bool             `json:"ok"`
		Data   json.RawMessage  `json:"data"`
		Error  *store.ErrorInfo `json:"error"`
	}
	decoder := json.NewDecoder(reply.Body)
	decoder.UseNumber()
	if err := decoder.Decode(&envelope); err != nil || envelope.Schema != store.SchemaVersion {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("daemon returned an invalid response")
	}
	if envelope.OK && reply.StatusCode == http.StatusOK && len(envelope.Data) > 0 && envelope.Error == nil {
		return envelope.Data, nil
	}
	if envelope.Error != nil {
		status, _ := store.ControlErrorStatus(envelope.Error.Code)
		if reply.StatusCode == status {
			return nil, store.ControlError(envelope.Error.Code, envelope.Error.Message, envelope.Error.Details)
		}
	}
	return nil, fmt.Errorf("daemon returned an unexpected HTTP %d response", reply.StatusCode)
}

func commandContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	signalContext, interrupt := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	if timeout == 0 {
		return signalContext, interrupt
	}
	ctx, cancel := context.WithTimeout(signalContext, timeout)
	return ctx, func() { cancel(); interrupt() }
}

func printControlResult(inv Invocation, data json.RawMessage, message string) error {
	if inv.JSON {
		return WriteSuccess(inv.Stdout, data)
	}
	_, err := fmt.Fprintln(inv.Stdout, message)
	return err
}
