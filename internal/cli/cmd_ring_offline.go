package cli

import (
	"context"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/compiler"
	"github.com/poryatlas/hoopa/internal/daemon"
	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

// A static preview has no manager, RPC client or approvable plan. Keep runtime
// evidence unknown even when the last committed declaration matches the file.
func offlineRingPreview(ctx context.Context, paths store.Paths, endpoint, name string, gate map[string]any) (json.RawMessage, error) {
	lock, err := paths.LockConfigReadOnly(ctx)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	cfg, present, err := store.LoadRingConfig(lock.Root())
	if err != nil {
		return nil, err
	}
	base, err := store.LoadConfig(lock.Root())
	if err != nil {
		return nil, err
	}
	routes, err := route.LoadRoutes(lock)
	if err != nil {
		return nil, err
	}
	ports, err := compiler.RingReservedPorts(base, routes.Routes, "")
	if err != nil {
		return nil, err
	}
	if err := compiler.PreflightRing(cfg, ports, nil); err != nil {
		return nil, err
	}
	in := cfg.Inbound
	out := map[string]any{
		"offline": true, "reason": "offline_preview", "authorization": "unknown",
		"listener": "unknown", "target_scope": "unknown", "inbound_configured": in.Enabled,
		"max_ttl": in.MaxTTL.String(), "close_all_effect": daemon.RingCloseAllEffect,
	}
	switch endpoint {
	case "config/plan", "services/list":
		var summary map[string]any
		if present || endpoint == "config/plan" {
			summary, err = daemon.OfflineRingConfigSummary(paths, cfg, present)
			if err != nil {
				return nil, err
			}
		}
		services := make([]map[string]any, 0, len(in.Services))
		svcKeys := make([]string, 0, len(in.Services))
		for key := range in.Services {
			svcKeys = append(svcKeys, key)
		}
		sort.Strings(svcKeys)
		for _, key := range svcKeys {
			svc := map[string]any{}
			staticService(svc, in, key)
			staticServicePublication(svc, summary)
			services = append(services, svc)
		}
		out["services"] = services
		if endpoint == "config/plan" {
			for k, v := range summary {
				out[k] = v
			}
		}
	case "services/plan", "services/status":
		if _, ok := in.Services[name]; !ok {
			return nil, &store.ErrorInfo{Code: "lease_not_found", Message: "No local declaration for this service.", ExitCode: ExitValidation}
		}
		staticService(out, in, name)
		if endpoint == "services/status" {
			summary, err := daemon.OfflineRingConfigSummary(paths, cfg, present)
			if err != nil {
				return nil, err
			}
			staticServicePublication(out, summary)
		}
	case "inbound/plan":
		if err := staticGate(out, cfg, ports, name, gate); err != nil {
			return nil, err
		}
	default:
		return nil, ErrDaemonAbsentOrDead
	}
	if out["public_certificate_transparency"] == true {
		out["disclosure_notice"] = daemon.RingDisclosureNotice
	}
	return json.Marshal(out)
}

func staticService(out map[string]any, in store.RingInboundConfig, name string) {
	s := in.Services[name]
	out["kind"], out["name"], out["resume"] = "service", name, s.Resume
	out["protocol"], out["target"], out["port"] = s.Protocol, s.Target, s.Port
	out["public_certificate_transparency"] = s.Protocol == "https"
	out["source_filters"] = staticSources(in.RingSources, s.RingSources, store.RingSources{})
	out["approved"], out["paused"], out["published"] = nil, nil, nil
}

func staticServicePublication(out, summary map[string]any) {
	out["desired"] = map[string]any{"protocol": out["protocol"], "port": out["port"], "target": out["target"], "resume": out["resume"]}
	out["committed_revision"], out["actual"] = summary["committed_revision"], nil
}

func staticSources(layers ...store.RingSources) []wire.SourceFilter {
	filters := make([]wire.SourceFilter, len(layers))
	for i, layer := range layers {
		filters[i] = wire.SourceFilter{State: layer.State(), Peers: layer.AllowPeers, Tags: layer.AllowTags}
	}
	return filters
}

var ringGateTag = regexp.MustCompile(`^tag:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validInvocationSources(peers, tags []string) bool {
	for _, list := range [][]string{peers, tags} {
		if len(list) > 256 {
			return false
		}
		seen := make(map[string]bool, len(list))
		for _, value := range list {
			if seen[value] || value == "" || len(value) > 128 || strings.ContainsAny(value, `*?[]/\,`) ||
				strings.IndexFunc(value, func(c rune) bool { return c < '!' || c > '~' }) >= 0 {
				return false
			}
			seen[value] = true
		}
	}
	for _, tag := range tags {
		if !ringGateTag.MatchString(tag) {
			return false
		}
	}
	return true
}

func staticGate(out map[string]any, cfg store.RingConfiguration, ports []uint16, name string, body map[string]any) error {
	invalid := &store.ErrorInfo{Code: "validation_failed", Message: "Check the Gate name, preset, loopback target, port and allowed sources.", ExitCode: ExitValidation}
	in := cfg.Inbound
	p, preset := in.Presets[name]
	if _, service := in.Services[name]; service || preset && body["target"] != nil {
		return invalid
	}
	if !preset {
		p.Target, _ = body["target"].(string)
		p.Port, _ = body["port"].(uint16)
		if p.Target == "" || p.Port == 0 {
			return invalid
		}
		// Include the candidate in the same cross-check of targets and
		// reserved ports used by the configuration reader.
		if cfg.Inbound.Presets == nil {
			cfg.Inbound.Presets = make(map[string]store.RingPreset)
		}
		cfg.Inbound.Presets[name] = p
		if err := cfg.ValidateRingTargets(ports...); err != nil {
			return err
		}
	}
	peers, _ := body["allow_peers"].([]string)
	tags, _ := body["allow_tags"].([]string)
	invocation := store.RingSources{AllowPeers: peers, AllowTags: tags}
	if in.State() == "empty_deny_all" || p.State() == "empty_deny_all" ||
		in.State() == "omitted" && p.State() == "omitted" && invocation.State() == "omitted" {
		return invalid
	}
	protocol, _ := body["protocol"].(string)
	if protocol == "" {
		protocol = "tcp"
	}
	ttl := p.TTL
	if raw, ok := body["ttl"].(string); ok {
		ttl, _ = time.ParseDuration(raw)
	}
	if ttl == 0 {
		ttl = in.DefaultTTL
	}
	out["kind"], out["name"], out["protocol"] = "gate", name, protocol
	out["target"], out["port"], out["ttl"] = p.Target, p.Port, ttl.String()
	out["source_filters"] = staticSources(in.RingSources, p.RingSources, invocation)
	out["public_certificate_transparency"] = protocol == "https"
	return nil
}
