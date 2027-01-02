package daemon

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
)

type connectionView struct {
	ID          string   `json:"id"`
	Route       string   `json:"route"`
	Pool        string   `json:"pool,omitempty"`
	Source      string   `json:"source"`
	Destination string   `json:"destination"`
	Network     string   `json:"network"`
	Rule        string   `json:"rule"`
	Chains      []string `json:"chains"`
	Upload      uint64   `json:"upload"`
	Download    uint64   `json:"download"`
	Start       string   `json:"start"`
}

type connectionSnapshot struct {
	DownloadTotal uint64           `json:"download_total"`
	UploadTotal   uint64           `json:"upload_total"`
	Connections   []connectionView `json:"connections"`
}

type connectionFilter struct{ route, pool, host string }

func readConnectionFilter(r *http.Request) (connectionFilter, error) {
	invalid := store.ControlError("invalid_request", "Expected at most one nonempty route, pool, and host filter", nil)
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return connectionFilter{}, invalid
	}
	var filter connectionFilter
	for key, values := range query {
		if len(values) != 1 || values[0] == "" {
			return connectionFilter{}, invalid
		}
		switch key {
		case "route":
			if store.ValidateRouteName(values[0]) != nil {
				return connectionFilter{}, invalid
			}
			filter.route = values[0]
		case "pool":
			if store.ValidateRouteName(values[0]) != nil {
				return connectionFilter{}, invalid
			}
			filter.pool = values[0]
		case "host":
			filter.host = strings.ToLower(values[0])
		default:
			return connectionFilter{}, invalid
		}
	}
	return filter, nil
}

func (s *Server) connectionClient() (*core.Client, error) {
	runtime, err := core.ReadRuntime(s.state)
	if err != nil {
		return nil, err
	}
	if runtime == nil {
		return nil, coreStopped()
	}
	alive, err := platform.TaintAlive(runtime.CoreIdentity)
	if err != nil {
		return nil, err
	}
	if !alive {
		return nil, coreStopped()
	}
	return s.controller(runtime)
}

func snapshotConnections(ctx context.Context, client *core.Client) (core.Connections, error) {
	rpc, cancel := context.WithTimeout(ctx, activationWait)
	defer cancel()
	return client.Connections(rpc)
}

func projectConnections(snapshot core.Connections, routes map[string]store.ActiveRouteState, filter connectionFilter) connectionSnapshot {
	ports := make(map[uint16]string, len(routes))
	for name, route := range routes {
		if route.ListenPort != 0 {
			ports[route.ListenPort] = name
		}
	}
	view := connectionSnapshot{
		DownloadTotal: snapshot.DownloadTotal, UploadTotal: snapshot.UploadTotal,
		Connections: make([]connectionView, 0, len(snapshot.Connections)),
	}
	for _, conn := range snapshot.Connections {
		m := conn.Metadata
		name, named := strings.CutPrefix(m.InboundName, "hoopa-in::")
		if _, published := routes[name]; !named || !published {
			name = ports[uint16(m.InboundPort)]
		}
		host := m.Host
		if host == "" {
			host = m.DestinationIP
		}
		if (filter.route != "" && filter.route != name) ||
			(filter.pool != "" && !containsString(conn.Chains, "hoopa-pool::"+filter.pool)) ||
			!strings.Contains(strings.ToLower(host), filter.host) {
			continue
		}
		view.Connections = append(view.Connections, connectionView{
			ID: conn.ID, Route: name, Pool: extractExplicitPool(conn.Chains), Source: connectionAddress(m.SourceIP, m.SourcePort),
			Destination: connectionAddress(host, m.DestinationPort), Network: m.Network, Rule: conn.Rule,
			Chains: append([]string{}, conn.Chains...), Upload: conn.Upload, Download: conn.Download, Start: conn.Start,
		})
	}
	return view
}

func connectionAddress(host string, port core.ConnectionPort) string {
	if host == "" || port == 0 {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	filter, err := readConnectionFilter(r)
	if err != nil {
		writeError(w, err)
		return
	}
	state, err := store.ReadRuntimeState(s.state, s.paths.ConfigDir)
	if err != nil {
		writeError(w, err)
		return
	}
	client, err := s.connectionClient()
	if err != nil {
		writeError(w, err)
		return
	}
	defer client.CloseIdleConnections()
	snapshot, err := snapshotConnections(r.Context(), client)
	if err != nil {
		writeError(w, err)
		return
	}
	writeSuccess(w, projectConnections(snapshot, state.Routes, filter))
}

func (s *Server) handleCloseConnection(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || !emptyConnectionBody(r) {
		writeError(w, store.ControlError("invalid_request", "Closing a connection accepts only its ID", nil))
		return
	}
	id := r.PathValue("id")
	s.connectionMutationResponse(r.Context(), func(ctx context.Context) (any, error) {
		client, err := s.connectionClient()
		if err != nil {
			return nil, err
		}
		defer client.CloseIdleConnections()
		rpc, cancel := context.WithTimeout(context.WithoutCancel(ctx), activationWait)
		defer cancel()
		if err := client.CloseConnection(rpc, id); err != nil {
			return nil, err
		}
		return map[string]any{"id": id, "requested": true}, nil
	}).write(w)
}

func (s *Server) handleCloseConnections(w http.ResponseWriter, r *http.Request) {
	if !emptyConnectionBody(r) {
		writeError(w, store.ControlError("invalid_request", "Closing connections does not accept a body", nil))
		return
	}
	filter, err := readConnectionFilter(r)
	if err != nil {
		writeError(w, err)
		return
	}
	s.connectionMutationResponse(r.Context(), func(ctx context.Context) (any, error) {
		ctx, cancel := s.settlement(ctx)
		defer cancel()
		return s.closeMatchingConnections(ctx, filter)
	}).write(w)
}

func emptyConnectionBody(r *http.Request) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1))
	return err == nil && len(body) == 0
}

type closeConnectionsResult struct {
	MatchedCount          int      `json:"matched_count"`
	RequestedCount        int      `json:"requested_count"`
	FailedIDs             []string `json:"failed_ids"`
	RemainingMatchedCount int      `json:"remaining_matched_count"`
}

func (s *Server) closeMatchingConnections(ctx context.Context, filter connectionFilter) (closeConnectionsResult, error) {
	client, err := s.connectionClient()
	if err != nil {
		return closeConnectionsResult{}, err
	}
	defer client.CloseIdleConnections()
	before, err := snapshotConnections(ctx, client)
	if err != nil {
		return closeConnectionsResult{}, err
	}
	var activeRoutes map[string]store.ActiveRouteState
	if active := s.publishedRuntime.Load(); active != nil {
		activeRoutes = active.Routes
	}
	matches := map[string]bool{}
	for _, conn := range projectConnections(before, activeRoutes, filter).Connections {
		if conn.ID != "" {
			matches[conn.ID] = true
		}
	}
	result := closeConnectionsResult{MatchedCount: len(matches), FailedIDs: []string{}}
	if filter == (connectionFilter{}) {
		rpc, cancel := context.WithTimeout(ctx, activationWait)
		err := client.CloseConnections(rpc)
		cancel()
		if err != nil {
			return closeConnectionsResult{}, err
		}
	} else {
		ids := make([]string, 0, len(matches))
		for id := range matches {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			rpc, cancel := context.WithTimeout(ctx, activationWait)
			err := client.CloseConnection(rpc, id)
			cancel()
			if err != nil {
				result.FailedIDs = append(result.FailedIDs, id)
			}
		}
	}
	result.RequestedCount = result.MatchedCount - len(result.FailedIDs)
	after, err := snapshotConnections(ctx, client)
	if err != nil {
		return closeConnectionsResult{}, err
	}
	for _, conn := range after.Connections {
		if matches[conn.ID] {
			result.RemainingMatchedCount++
			delete(matches, conn.ID)
		}
	}
	return result, nil
}
