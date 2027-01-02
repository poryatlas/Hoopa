package route

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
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
	resp, err := f.GetResponse(ctx, rawURL, mode, limit)
	return resp.Body, err
}

// HTTPResponse contains the final successful response and its header receipt time.
type HTTPResponse struct {
	Body      []byte
	Header    http.Header
	FetchedAt time.Time
}

// NewZeroRedirectHTTPClient returns a client that uses the selected outbound
// path without following redirects. For an already resolved proxy URL, use
// Mode "proxy_url" and put the endpoint in Route. The returned *http.Transport
// can be cloned before a caller installs request-specific dial hooks.
func (f Fetcher) NewZeroRedirectHTTPClient(ctx context.Context, mode store.FetchConfig, timeout time.Duration) (*http.Client, error) {
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 30 * time.Second
	}
	// Leave time for the client to receive a typed proxy dial failure
	// before its overall request timeout expires.
	dialTimeout := min(max(timeout/2, time.Nanosecond), 10*time.Second)
	transport, err := f.newTransport(ctx, mode, dialTimeout, true)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func (f Fetcher) GetResponse(ctx context.Context, rawURL string, mode store.FetchConfig, limit int64) (HTTPResponse, error) {
	if err := store.ValidateFetchURL(rawURL); err != nil {
		return HTTPResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return HTTPResponse{}, invalidf("could not create an HTTP fetch request")
	}
	transport, err := f.transport(ctx, mode)
	if err != nil {
		return HTTPResponse{}, err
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
		return HTTPResponse{}, fetchError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return HTTPResponse{}, fmt.Errorf("HTTP fetch returned status %d", resp.StatusCode)
	}
	result := HTTPResponse{Header: resp.Header, FetchedAt: time.Now().UTC()}
	data, err := store.ReadBounded(resp.Body, limit)
	if err != nil {
		return result, fetchError(err)
	}
	result.Body = data
	return result, nil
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
	return f.newTransport(ctx, mode, 10*time.Second, false)
}

func (f Fetcher) newTransport(ctx context.Context, mode store.FetchConfig, dialTimeout time.Duration, allowProxyURL bool) (*http.Transport, error) {
	if mode.Mode == "" {
		mode.Mode = "direct"
	}
	useProxyURL := allowProxyURL && mode.Mode == "proxy_url"
	if !useProxyURL {
		if err := mode.Validate(); err != nil {
			return nil, err
		}
	}
	dialer := &net.Dialer{Timeout: dialTimeout}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		ForceAttemptHTTP2:      true,
		TLSHandshakeTimeout:    dialTimeout,
		MaxResponseHeaderBytes: 1 << 20,
	}
	if mode.Mode == "direct" {
		return transport, nil
	}
	var proxyURL, routeName string
	if useProxyURL {
		proxyURL = mode.Route
		if err := ValidateExternalURL(proxyURL); err != nil {
			return nil, err
		}
	} else {
		routeName = mode.Route
		resolved, err := f.resolve(ctx, routeName)
		if err != nil {
			return nil, err
		}
		proxyURL = resolved.ProxyURL
	}
	proxy, err := url.Parse(proxyURL)
	if err != nil {
		return nil, unavailable(routeName, "invalid_proxy_endpoint")
	}
	// net/http implements HTTP, HTTPS, SOCKS5 and SOCKS5h proxying itself,
	// including resolving SOCKS destination names at the proxy.
	transport.Proxy = http.ProxyURL(proxy)
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, addr)
		if err != nil && ctx.Err() == nil {
			return nil, unavailable(routeName, "proxy_unreachable")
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
	index := -1
	for i, r := range file.Routes {
		if r.Name == name {
			index = i
			break
		}
	}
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
