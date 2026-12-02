package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

type PeerVerifyFunc func(context.Context, net.Conn, platform.ProcessIdentity) error

type ClientOptions struct {
	VerifyPeer        PeerVerifyFunc
	DisableKeepAlives bool
	ConnWrapHook      func(net.Conn) net.Conn
	singleAttempt     bool
}

type Client struct {
	baseURL       string
	secret        string
	http          *http.Client
	singleAttempt bool
}

// NewClient sends controller requests only after the expected process owns
// the accepted side of the exact loopback connection.
func NewClient(listen, secret string, expected platform.ProcessIdentity, opts ClientOptions) (*Client, error) {
	address, err := store.ParseLoopbackAddrPort(listen)
	if err != nil {
		return nil, err
	}
	if secret == "" || strings.ContainsAny(secret, " \t\r\n") {
		return nil, validationFailed("invalid Mihomo controller secret")
	}
	verify := opts.VerifyPeer
	if verify == nil {
		verify = platform.VerifyTCPPeer
	}
	listen = address.String()
	dialer := &net.Dialer{}
	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: opts.DisableKeepAlives,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != listen {
				return nil, errors.New("unexpected Mihomo controller dial target")
			}
			watch, _ := ctx.Value(probeWriteWatchKey{}).(*writeWatch)
			if opts.singleAttempt {
				// The transport detaches dial cancellation so it can reuse a
				// connection. Probes never reuse connections.
				if watch != nil {
					ctx = watch.ctx
				}
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				fd, err := platform.OpenVerifiedPidfd(expected)
				if err != nil {
					return nil, fmt.Errorf("verify Mihomo process before dialing: %w", err)
				}
				defer unix.Close(fd)
			}
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if err := verify(ctx, conn, expected); err != nil {
				conn.Close()
				return nil, fmt.Errorf("verify Mihomo controller peer: %w", err)
			}
			cc := &controllerConn{Conn: conn}
			if watch != nil {
				cc.watch.Store(watch)
			}
			if opts.ConnWrapHook != nil {
				return opts.ConnWrapHook(cc), nil
			}
			return cc, nil
		},
	}
	return &Client{
		baseURL:       "http://" + listen,
		secret:        secret,
		singleAttempt: opts.singleAttempt,
		http: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("Mihomo controller redirect rejected")
			},
		},
	}, nil
}

func (c *Client) CloseIdleConnections() { c.http.CloseIdleConnections() }

func (c *Client) Version(ctx context.Context) (string, error) {
	var reply struct {
		Version string `json:"version"`
	}
	if err := c.get(ctx, "/version", &reply); err != nil {
		return "", err
	}
	if reply.Version == "" {
		return "", errors.New("Mihomo controller version is missing")
	}
	return reply.Version, nil
}

type Group struct {
	Now string   `json:"now"`
	All []string `json:"all"`
}

func (c *Client) GetGroup(ctx context.Context, group string) (Group, error) {
	var reply Group
	if err := c.get(ctx, "/proxies/"+url.PathEscape(group), &reply); err != nil {
		return Group{}, err
	}
	if reply.Now == "" || reply.All == nil {
		return Group{}, errors.New("Mihomo controller selector state is incomplete")
	}
	return reply, nil
}

func (c *Client) Reload(ctx context.Context, config []byte) (MutationResult, error) {
	return c.put(ctx, "/configs?force=true", map[string]string{"payload": string(config)})
}

func (c *Client) PutGroup(ctx context.Context, group, node string) (MutationResult, error) {
	return c.put(ctx, "/proxies/"+url.PathEscape(group), map[string]string{"name": node})
}

// MutationResult reports controller acknowledgement separately from whether
// a request write may have started. On failure, the caller can conservatively
// treat a started write as unconfirmed.
type MutationResult struct {
	WroteAnyByte     bool
	ResponseReceived bool
	StatusCode       int
}

func (c *Client) get(ctx context.Context, path string, result any) error {
	resp, err := c.request(ctx, http.MethodGet, path, nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Mihomo controller returned HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(result); err != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		return errors.New("Mihomo controller returned invalid JSON")
	}
	return nil
}

func (c *Client) put(ctx context.Context, path string, payload map[string]string) (MutationResult, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return MutationResult{}, err
	}
	resp, result, err := c.watchedRequest(ctx, http.MethodPut, path, bytes.NewReader(body), nil)
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return result, fmt.Errorf("Mihomo controller returned HTTP %d", resp.StatusCode)
	}
	return result, nil
}

type probeWriteWatchKey struct{}

func (c *Client) watchedRequest(ctx context.Context, method, path string, body io.Reader, beforeFirstWrite func() error) (*http.Response, MutationResult, error) {
	watch := &writeWatch{ctx: ctx, beforeFirstWrite: beforeFirstWrite}
	ctx = context.WithValue(ctx, probeWriteWatchKey{}, watch)
	resp, err := c.request(ctx, method, path, body, watch)
	result := MutationResult{WroteAnyByte: watch.finish()}
	if resp != nil {
		result.ResponseReceived = true
		result.StatusCode = resp.StatusCode
	}
	return resp, result, err
}

func (c *Client) request(ctx context.Context, method, path string, body io.Reader, watch *writeWatch) (*http.Response, error) {
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if cc, ok := info.Conn.(*controllerConn); ok {
				cc.watch.Store(watch)
			}
		},
	})
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, errors.New("could not construct Mihomo controller request")
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.singleAttempt {
		// Observe every controller response directly, including redirects
		// that could fail URL parsing inside http.Client.Do.
		return c.http.Transport.RoundTrip(req)
	}
	return c.http.Do(req)
}

type controllerConn struct {
	net.Conn
	watch atomic.Pointer[writeWatch]
}

func (c *controllerConn) Write(data []byte) (int, error) {
	if watch := c.watch.Load(); watch != nil && len(data) > 0 {
		if err := watch.begin(); err != nil {
			return 0, err
		}
	}
	return c.Conn.Write(data)
}

type writeWatch struct {
	ctx              context.Context
	mu               sync.Mutex
	started          bool
	finished         bool
	beforeFirstWrite func() error
}

func (w *writeWatch) begin() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.finished {
		return context.Canceled
	}
	if !w.started {
		if err := w.ctx.Err(); err != nil {
			return err
		}
		if w.beforeFirstWrite != nil {
			if err := w.beforeFirstWrite(); err != nil {
				return err
			}
		}
	}
	// Latch before calling Write because an in-flight syscall may complete
	// after cancellation returns control to the caller.
	w.started = true
	return nil
}

func (w *writeWatch) finish() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.finished = true
	return w.started
}
