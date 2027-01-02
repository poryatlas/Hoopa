package cli

import (
	"sort"
	"strings"
)

// Help and completion must work in an empty workspace, even with a broken
// configuration. Never interpolate command arguments or live defaults here.
func commandDetails(args []string) string {
	if len(args) == 0 {
		return ""
	}
	op := ""
	if len(args) > 1 {
		op = args[1]
	}
	switch args[0] {
	case "ring":
		switch op {
		case "apply":
			return "\nPreview with --dry-run. Use --offline for static checks only. Bare apply reads and commits a fresh configuration plan. Supply both digest and revision to pin a reviewed plan.\nA commit can revoke access. Services need separate approval. Use hoopa apply for core or route changes.\nExample\n  hoopa ring apply --dry-run --json"
		case "service":
			return "\nRead the current plan before enabling or resuming. Copy its digest, expiry, authorization generation and service revision verbatim.\nEnable requires --confirm-long-lived. For HTTPS, --confirm-fqdn consents to permanent public disclosure of the exact hostname in certificate transparency logs.\nPause persists across restarts. Resume requires the original approval and a fresh plan. Disable retires that approval. None of these operations runs ring up.\nCheck pending work with hoopa ring operation status ID. Offline output contains only static declarations.\nExample\n  hoopa ring service plan web --json"
		case "operation":
			return "\nCancel affects pending work only. Check the returned state. Pause a published service or close a published Gate separately.\nExample\n  hoopa ring operation status OPERATION_ID --json"
		case "open":
			return "\nGates default to TCP on every port, including 443. Preview HTTPS with --dry-run. Repeat the same arguments with the reviewed plan fields.\n--confirm-fqdn consents to permanent public disclosure of the exact hostname in certificate transparency logs. Preparation counts against the Gate TTL (maximum 12h).\nExample\n  hoopa ring open preview --protocol https --port 8443 --target 127.0.0.1:3000 --ttl 30m --allow-peer n-example-phone --dry-run"
		}
		if op == "login" {
			return "\nOpen the one-time browser URL, then verify the Tailnet ID and MagicDNS suffix before confirming the binding.\nLogin binds or refreshes Tailnet identity only and leaves Ring stopped with zero active capabilities until you run hoopa ring up (committed template) or hoopa ring up --mode ... --for DUR.\nWith redirected input or output, or with --json, rerun login after browser sign-in to see the candidate.\nConfirm the displayed network with --confirm-tailnet ID --operation-id OPERATION, or cancel with --cancel OPERATION.\nBefore browser sign-in, --confirm-tailnet ID sets the expected network.\nUse --auth-key-stdin to supply one auth key through standard input."
		}
		return "\nBare up activates the committed config/ring.yaml template (failing closed if empty or outside schedule windows). Mode replaces all capabilities.\nExplicit non-zero overrides (--mode, --outbound/--inbound/--relay, mode, enable, relay on) require --for DUR (1m..schedule.max_session, default 12h, configurable up to 72h). Temporary Gate --ttl stays 1m..12h. Disabling a capability or stopping Ring requires no --for. Relay also accepts on, off and status.\nLogin binds or refreshes Tailnet identity only and leaves Ring stopped until you run ring up.\nUse open, list, extend, close and audit for temporary TCP or HTTPS Gates. Use apply and service for approved services.\nClosing one Gate leaves services alone. close --all, down, disabling inbound and lockdown persistently pause services.\nUse status, watch, peers, ping, netcheck, doctor, history and logs for diagnostics and live monitoring.\nDown closes Ring streams. Lockdown blocks grants across restarts. Unlock leaves Ring stopped.\nUse status --offline or doctor --offline for unverified local inspection. Login reads a key only from stdin.\nUse migrate --dry-run to check legacy cleanup before offline migration.\nExample\n  hoopa ring up --mode outbound-only --for 1h\n  hoopa ring ping build --method disco --samples 5 --json\n  hoopa ring doctor --peer build --port 22 --route daily\n  hoopa ring watch --peer build --json"
	case "route", "pool":
		if op == "set" && args[0] == "route" {
			return "\nEdit desired routes only. Run hoopa apply to publish. Domains are exact names."
		}
		if op != "add" && op != "update" {
			return ""
		}
		details := `
  --sub NAME  --include RE  --exclude RE  --node NAME (repeatable)
  --desc TEXT  --empty-policy block|reject (default block)
  --strategy select|url-test|fallback (default select)
  --strategy-url URL (probe URL)  --strategy-interval SEC (300)
  --strategy-timeout MS (probe timeout)  --strategy-tolerance MS (50)
  --strategy-lazy true|false (true)`
		if op == "update" {
			details += "\n  --clear-subs --clear-include --clear-exclude --clear-nodes --clear-strategy-options"
		}
		if args[0] == "pool" {
			details += "\n  --pool NAME (repeatable child pool)"
			if op == "update" {
				details += " --clear-pools"
			}
			return details + "\nExample\n  hoopa pool " + op + " main --sub sub-a"
		}
		details += `
  --type external|rule-routed|pinned (required on add, immutable)
  --target ring (pinned add only, exclusive)
  --url URL (external)  --port PORT (managed)  --bind IP (loopback)
  --no-proxy HOST (repeatable)  --tier SUB[,SUB] (repeatable, pinned)
  --rule-mode custom|hybrid|subscription|rules (default custom)
  --rule-source SUB  --default-target DIRECT|REJECT|PROXY|ring|POOL (rules, default DIRECT)`
		if op == "update" {
			return details + "\n  --clear-rule-source --clear-default-target --clear-tiers --clear-no-proxy\nExample\n  hoopa route update private-net --port 28182"
		}
		return details + "\nExample\n  hoopa route add private-net --type pinned --port 28181 --target ring"
	case "config":
		if op == "set" {
			keys := make([]string, 0, len(configKeys))
			for k := range configKeys {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			return "\nKeys  " + strings.Join(keys, ", ") + "\nWrites disk settings only. Use --dry-run to preview.\nExample\n  hoopa config set core.startup restore --dry-run"
		}
	case "setup":
		return "\nDefault scenario auto. No downloads, shell edits or service installation unless explicitly requested.\nExample\n  hoopa setup --scenario managed --shell bash --dry-run"
	case "apply", "status":
		return "\nBy default readiness is informational. --require-ready checks local prerequisites and exits 6 when unverified. --route limits only that check.\nExample\n  hoopa " + args[0] + " --require-ready --route private-net --json"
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
	return ""
}
