package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/notify"
	"github.com/poryatlas/hoopa/internal/store"
	"github.com/poryatlas/hoopa/internal/tailscale"
)

func (s *Server) handleGateStatus(w http.ResponseWriter, r *http.Request) {
	s.gateHandler(w, r, func(ctx context.Context) (any, error) {
		if s.gate == nil {
			return nil, store.ControlError("tailscale_disabled", "Gate manager is not initialized", nil)
		}
		q := r.URL.Query()
		withNetcheck := false
		if raw := q.Get("netcheck"); raw != "" {
			v, err := strconv.ParseBool(raw)
			if err != nil {
				return nil, store.ControlError("invalid_request", "netcheck query parameter must be true or false", nil)
			}
			withNetcheck = v
		}
		timeout := 10 * time.Second
		if raw := q.Get("timeout_ms"); raw != "" {
			ms, err := strconv.Atoi(raw)
			if err != nil || ms < 500 || ms > 60000 {
				return nil, store.ControlError("invalid_request", "timeout_ms must be between 500 and 60000", nil)
			}
			timeout = time.Duration(ms) * time.Millisecond
		}
		return s.gate.Status(ctx, withNetcheck, timeout, nil)
	})
}

func (s *Server) handleGateOpen(w http.ResponseWriter, r *http.Request) {
	s.gateHandler(w, r, func(ctx context.Context) (any, error) {
		if s.gate == nil {
			return nil, store.ControlError("tailscale_disabled", "Gate manager is not initialized", nil)
		}
		var req tailscale.OpenRequest
		if err := readRequest(r, &req); err != nil {
			return nil, err
		}
		if err := tailscale.ValidateOpenSource(req); err != nil {
			return nil, err
		}
		return s.gate.Open(ctx, req)
	})
}

func (s *Server) handleGateExtend(w http.ResponseWriter, r *http.Request) {
	s.gateHandler(w, r, func(ctx context.Context) (any, error) {
		if s.gate == nil {
			return nil, store.ControlError("tailscale_disabled", "Gate manager is not initialized", nil)
		}
		var req struct {
			Name string `json:"name"`
			All  bool   `json:"all"`
			TTL  string `json:"ttl"`
		}
		if err := readRequest(r, &req); err != nil {
			return nil, err
		}
		leases, err := s.gate.Extend(ctx, req.Name, req.All, req.TTL)
		if err != nil {
			return nil, err
		}
		return map[string]any{"leases": leases}, nil
	})
}

func (s *Server) handleGateClose(w http.ResponseWriter, r *http.Request) {
	s.gateHandler(w, r, func(ctx context.Context) (any, error) {
		if s.gate == nil {
			return nil, store.ControlError("tailscale_disabled", "Gate manager is not initialized", nil)
		}
		var req struct {
			Name string `json:"name"`
			All  bool   `json:"all"`
		}
		if err := readRequest(r, &req); err != nil {
			return nil, err
		}
		return s.gate.Close(ctx, req.Name, req.All, "user_close")
	})
}

func (s *Server) handleGateLogin(w http.ResponseWriter, r *http.Request) {
	s.gateHandler(w, r, func(ctx context.Context) (any, error) {
		if s.gate == nil {
			return nil, store.ControlError("tailscale_disabled", "Gate manager is not initialized", nil)
		}
		var req struct {
			Wait           *bool  `json:"wait"`
			Cancel         bool   `json:"cancel"`
			TimeoutSec     *int   `json:"timeout_sec"`
			LoginAttemptID string `json:"login_attempt_id"`
		}
		if err := readRequest(r, &req); err != nil {
			return nil, err
		}
		wait := true
		if req.Wait != nil {
			wait = *req.Wait
		}
		timeout := 60 * time.Second
		if req.TimeoutSec != nil {
			if *req.TimeoutSec < 5 || *req.TimeoutSec > 300 {
				return nil, store.ControlError("invalid_request", "timeout_sec must be between 5 and 300", nil)
			}
			timeout = time.Duration(*req.TimeoutSec) * time.Second
		}
		if req.Cancel {
			return map[string]bool{"canceled": true}, s.gate.CancelUnauthLogin(ctx, req.LoginAttemptID)
		}
		return s.gate.Login(ctx, wait, timeout)
	})
}

func (s *Server) handleGateLogout(w http.ResponseWriter, r *http.Request) {
	s.gateHandler(w, r, func(ctx context.Context) (any, error) {
		if s.gate == nil {
			return nil, store.ControlError("tailscale_disabled", "Gate manager is not initialized", nil)
		}
		var req struct{}
		if err := readRequest(r, &req); err != nil {
			return nil, err
		}
		if err := s.gate.Logout(ctx); err != nil {
			return nil, err
		}
		return map[string]any{"logged_out": true}, nil
	})
}

func (s *Server) handleGateLogs(w http.ResponseWriter, r *http.Request) {
	s.gateHandler(w, r, func(ctx context.Context) (any, error) {
		if s.gate == nil {
			return nil, store.ControlError("tailscale_disabled", "Gate manager is not initialized", nil)
		}
		lines := 100
		if raw := r.URL.Query().Get("lines"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 1000 {
				return nil, store.ControlError("invalid_request", "lines must be between 1 and 1000", nil)
			}
			lines = n
		}
		entries, err := s.gate.Logs(ctx, lines)
		if err != nil {
			return nil, err
		}
		return map[string]any{"lines": entries}, nil
	})
}

func (s *Server) gateHandler(w http.ResponseWriter, r *http.Request, op func(context.Context) (any, error)) {
	s.v2Handler(w, r, func(ctx context.Context) (any, error) {
		secrets := s.gateResponseSecrets(ctx)
		data, err := op(ctx)
		if err != nil && ctx.Err() != nil && errors.Is(err, context.Canceled) {
			return nil, err
		}
		return redactGateResponse(data, err, secrets)
	})
}

func redactGateResponse(data any, err error, secrets []string) (any, error) {
	if err != nil {
		info := *controlError(err)
		info.Message = store.Redact(info.Message, secrets...)
		if raw, encodeErr := json.Marshal(info.Details); encodeErr == nil {
			info.Details, _ = store.RedactValue(json.RawMessage(raw), secrets...).(map[string]any)
		} else {
			info.Details = nil
		}
		return nil, &info
	}
	// Marshal typed reports before walking their fields so JSON names,
	// omission rules, and numeric precision survive redaction.
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, store.ControlError("internal_error", "Could not encode the Gate response", nil)
	}
	return store.RedactValue(json.RawMessage(raw), secrets...), nil
}

func (s *Server) gateResponseSecrets(ctx context.Context) []string {
	ctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	var secrets []string
	if s.gate != nil {
		secrets = s.gate.CachedAuthKeySecrets()
	}
	lock, err := s.paths.LockConfigContext(ctx, false)
	if err != nil {
		return secrets
	}
	defer lock.Close()
	if cfg, _, err := store.LoadTailscaleConfig(lock.Root()); err == nil {
		secrets = append(secrets, cfg.ActiveAuthKeySecrets()...)
	}
	if prepared, err := notify.LoadNotifyConfigResilient(lock.Root()); err == nil {
		for _, channel := range prepared.Config.Channels {
			if !channel.IsEnabled() {
				continue
			}
			secrets = append(secrets, readGateSecret(channel.SecretFile))
			webhook := readGateSecret(channel.URLFile)
			secrets = append(secrets, webhook)
			if u, err := url.Parse(webhook); err == nil {
				if path := strings.Trim(u.Path, "/"); path != "" {
					secrets = append(secrets, path)
					if i := strings.LastIndexByte(path, '/'); i >= 0 {
						secrets = append(secrets, path[i+1:])
					}
				}
				for _, values := range u.Query() {
					secrets = append(secrets, values...)
				}
			}
			var headers map[string]string
			if raw := readGateSecret(channel.HeadersFile); raw != "" && store.DecodeYAML([]byte(raw), &headers) == nil {
				for _, value := range headers {
					secrets = append(secrets, value)
				}
			}
		}
	}
	return secrets
}

func readGateSecret(path string) string {
	if path == "" {
		return ""
	}
	const limit = 64 * 1024
	file, stat, err := store.OpenAbsoluteFileVerifiedReadOnly(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	if stat.Size > limit {
		return ""
	}
	bytes, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(bytes) > limit {
		return ""
	}
	return strings.TrimSpace(string(bytes))
}

func (s *Server) handleGateAudit(w http.ResponseWriter, r *http.Request) {
	s.gateHandler(w, r, func(ctx context.Context) (any, error) {
		if s.gate == nil {
			return nil, store.ControlError("tailscale_disabled", "Gate manager is not initialized", nil)
		}
		if r.URL.RawQuery != "" {
			return nil, store.ControlError("invalid_request", "Gate audits do not accept query parameters", nil)
		}
		ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		if r.Method == http.MethodPost {
			if err := readRequest(r, &struct{}{}); err != nil {
				return nil, err
			}
			return s.gate.Reap(ctx)
		}
		return s.gate.Audit(ctx)
	})
}
