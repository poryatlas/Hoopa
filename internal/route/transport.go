package route

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

const DefaultFetchLimit int64 = 16 << 20

// Fetcher uses either a direct connection or an explicitly resolved proxy for
// the entire request, including redirects. The core verifier is supplied by
// the caller so offline route resolution can use the platform implementation.
type Fetcher struct {
	Paths            store.Paths
	OpenCoreLiveness func(*store.Root) LocalCoreLiveness
	TaintAlive       func(CoreIdentity) (bool, error)
}

func (f Fetcher) Get(ctx context.Context, rawURL string, mode store.FetchConfig, limit int64) ([]byte, error) {
	if err := store.ValidateFetchURL(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, invalidf("could not create an HTTP fetch request")
	}
	transport, err := f.transport(ctx, mode)
	if err != nil {
		return nil, err
	}
	defer transport.CloseIdleConnections()
	client := http.Client{
		Transport: transport, Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if err := store.ValidateFetchURL(req.URL.String()); err != nil {
				return err
			}
			req.Header.Del("Referer")
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			// Prevent net/http from synthesizing Basic auth from the redirect URL.
			req.URL.User = nil
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fetchError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP fetch returned status %d", resp.StatusCode)
	}
	data, err := store.ReadBounded(resp.Body, limit)
	if err != nil {
		return nil, fetchError(err)
	}
	return data, nil
}

func fetchError(err error) error {
	// net/http errors can contain the request URL, redirect target, or remote
	// status text. Keep only classifications with a safe diagnostic.
	var routeErr *UnavailableError
	var netErr net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("HTTP fetch interrupted: %w", context.Canceled)
	case errors.As(err, &routeErr):
		return routeErr
	case errors.Is(err, store.ErrInputTooLarge):
		return fmt.Errorf("HTTP response exceeds the size limit")
	case errors.As(err, &netErr) && netErr.Timeout():
		return fmt.Errorf("HTTP fetch timed out: %w", context.DeadlineExceeded)
	default:
		return fmt.Errorf("HTTP fetch failed")
	}
}

func (f Fetcher) transport(ctx context.Context, mode store.FetchConfig) (*http.Transport, error) {
	if mode.Mode == "" {
		mode.Mode = "direct"
	}
	if err := mode.Validate(); err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		ForceAttemptHTTP2:      true,
		TLSHandshakeTimeout:    10 * time.Second,
		MaxResponseHeaderBytes: 1 << 20,
	}
	if mode.Mode == "direct" {
		return transport, nil
	}
	resolved, err := f.resolve(ctx, mode.Route)
	if err != nil {
		return nil, err
	}
	proxy, err := url.Parse(resolved.ProxyURL)
	if err != nil {
		return nil, unavailable(mode.Route, "invalid_proxy_endpoint")
	}
	// net/http implements HTTP, HTTPS, SOCKS5 and SOCKS5h proxying itself,
	// including resolving SOCKS destination names at the proxy.
	transport.Proxy = http.ProxyURL(proxy)
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, addr)
		if err != nil && ctx.Err() == nil {
			return nil, unavailable(mode.Route, "proxy_unreachable")
		}
		return conn, err
	}
	return transport, nil
}

func (f Fetcher) resolve(ctx context.Context, name string) (ResolvedRoute, error) {
	lock, err := f.Paths.LockConfigContext(ctx, false)
	if err != nil {
		return ResolvedRoute{}, err
	}
	defer lock.Close()
	cfg, err := lock.LoadConfig()
	if err != nil {
		return ResolvedRoute{}, err
	}
	file, err := LoadRoutes(lock)
	if err != nil {
		return ResolvedRoute{}, err
	}
	index := slices.IndexFunc(file.Routes, func(r Route) bool { return r.Name == name })
	if index < 0 {
		return ResolvedRoute{}, &UnavailableError{Route: name, Code: "route_not_found"}
	}
	state, err := store.OpenRoot(f.Paths.StateDir, false)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return ResolvedRoute{}, err
	}
	if state != nil {
		defer state.Close()
	}
	disk := DiskRuntime{State: state, ConfigDir: f.Paths.ConfigDir}
	resolver := Resolver{
		State: disk, Tx: disk,
		Taint: DiskTaintReader{State: state, Alive: f.TaintAlive},
	}
	if f.OpenCoreLiveness != nil {
		resolver.Core = f.OpenCoreLiveness(state)
	}
	return resolver.Resolve(file.Routes[index], cfg)
}
