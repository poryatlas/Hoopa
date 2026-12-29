package cli

import (
	"maps"
	"slices"
	"strings"
)

// Help and completion must work in an empty workspace, even with a broken
// configuration. Never interpolate command arguments or live defaults here.
func commandDetails(args []string) string {
	if len(args) == 0 {
		return ""
	}
	op, sub := "", ""
	if len(args) > 1 {
		op = args[1]
	}
	if len(args) > 2 {
		sub = args[2]
	}
	switch args[0] {
	case "tailscale":
		switch op {
		case "userspace":
			return `
Omitted settings keep their current values. Fresh defaults are shown below.
  --hostname LABEL                 DNS label (hoopa-ts)
  --identity persistent|ephemeral  Identity storage (persistent)
  --tailscale-binary PATH          CLI (managed selection, then tailscale on PATH)
  --tailscaled-binary PATH         Daemon (managed selection, then tailscaled on PATH)
  --control-url HTTPS_URL          Optional custom control server
  --auth-key-file FILE             Private 0600 file, or --clear-auth-key-file
  --outbound true|false            Enable default outbound (false)
  --outbound-listen ADDR:PORT      Loopback only (127.0.0.1:10855)
  --exit-node NAME                 Optional exit, or --clear-exit-node
  --exit-node-allow-lan true|false Allow LAN with exit node (false)
  --accept-routes true|false       Accept subnet routes (true)
  --udp-port PORT                  UDP port, 0 for automatic (0)
  --control-proxy-direct           Direct control connection (default)
  --control-proxy-route NAME       Explicit control and DERP route
  --no-logs-no-support true|false   Suppress support logs (true)
Example
  hoopa tailscale userspace set --hostname devbox-hoopa --outbound true
  hoopa tailscale mode set userspace`
		case "outbound":
			if sub == "add" || sub == "update" {
				return `
  --hostname LABEL  --control-url HTTPS_URL  --auth-key-file FILE (0600)
  --clear-auth-key-file  --exit-node NAME  --clear-exit-node
  --ephemeral BOOL  --accept-routes BOOL  --exit-node-allow-lan BOOL
  --magic-dns BOOL  --dns-domain SUFFIX (repeatable)  --clear-dns-domains
BOOL accepts true or false. New entries accept subnet routes by default.
Example
  hoopa tailscale outbound add work --hostname work-exit --accept-routes true`
			}
		}
	case "route", "pool":
		if op != "add" && op != "update" {
			return ""
		}
		details := `
  --sub NAME  --tailscale NAME  --include RE  --exclude RE  --node NAME (repeatable)
  --desc TEXT  --empty-policy block|reject (default block)
  --strategy select|url-test|fallback (default select)
  --strategy-url URL (probe URL)  --strategy-interval SEC (300)
  --strategy-timeout MS (probe timeout)  --strategy-tolerance MS (50)
  --strategy-lazy true|false (true)`
		if op == "update" {
			details += "\n  --clear-subs --clear-tailscale --clear-include --clear-exclude --clear-nodes --clear-strategy-options"
		}
		if args[0] == "pool" {
			details += "\n  --pool NAME (repeatable child pool)"
			if op == "update" {
				details += " --clear-pools"
			}
			return details + "\nExample\n  hoopa pool " + op + " tailnet --tailscale default"
		}
		details += `
  --type external|rule-routed|pinned (required on add, immutable)
  --url URL (external)  --port PORT (managed)  --bind IP (loopback)
  --no-proxy HOST (repeatable)  --tier SUB[,SUB] (repeatable, pinned)
  --rule-mode custom|hybrid|subscription|rules (default custom)
  --rule-source SUB  --default-target DIRECT|REJECT|PROXY|POOL (rules, default DIRECT)`
		if op == "update" {
			return details + "\n  --clear-rule-source --clear-default-target --clear-tiers --clear-no-proxy\nExample\n  hoopa route update private-net --port 28182"
		}
		return details + "\nExample\n  hoopa route add private-net --type pinned --port 28181 --tailscale default"
	case "config":
		if op == "set" {
			return "\nKeys  " + strings.Join(slices.Sorted(maps.Keys(configKeys)), ", ") + "\nWrites disk settings only. Use --dry-run to preview.\nExample\n  hoopa config set core.startup restore --dry-run"
		}
	case "setup":
		return "\nDefault scenario auto. No downloads, shell edits or service installation unless explicitly requested.\nExample\n  hoopa setup --scenario gate --shell bash --dry-run"
	case "apply", "status":
		return "\nBy default readiness is informational. --require-ready checks local prerequisites and exits 6 when unverified. --route limits only that check.\nExample\n  hoopa " + args[0] + " --require-ready --route private-net --json"
	case "gate":
		switch op {
		case "open":
			return "\nPrivate Tailnet only. Default TTL 2h unless configured. Removal requires a running daemon.\nExample\n  hoopa gate open demo --target 127.0.0.1:8080 --proto tcp --port 18080 --ttl 10m"
		case "audit", "reap":
			return "\nAudit compares recorded leases with Serve. Reap retries due removals only.\nExample\n  hoopa gate audit --json"
		}
	case "service":
		return "\nOnly the user manager is used. Installation does not enable, start or change linger.\nExample\n  hoopa service install --dry-run"
	case "rollback":
		return "\nDefault revalidates the last known good snapshot. Restoring history changes the runtime only.\nExample\n  hoopa rollback diff previous"
	case "diagnostics", "version":
		return "\nUse --offline to skip the daemon. No report is uploaded.\nExample\n  hoopa version --verbose --offline"
	case "telemetry":
		return "\nStop the daemon first. Restore previews by default.\nExample\n  hoopa telemetry restore --dry-run"
	case "notify":
		if op == "replay" {
			return "\nPreview by default. --apply queues eligible open incidents.\nExample\n  hoopa notify replay --dry-run"
		}
	}
	if (args[0] == "gate" || args[0] == "tailscale") && (op == "status" || op == "login") {
		if op == "login" {
			return "\nWait up to 60s by default. No Gate is opened.\nExample\n  hoopa tailscale login --no-wait"
		}
		return "\nDefault timeout 10s. Only --netcheck requests a network test.\nExample\n  hoopa gate status --offline"
	}
	return ""
}
