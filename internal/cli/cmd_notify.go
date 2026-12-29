package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/notify"
)

const (
	notifyChannelsSynopsis = "hoopa notify [channels] [--json]"
	notifyTestSynopsis     = "hoopa notify test [--json] [--] <channel-name>"
)

func (a App) notifyCommand(inv Invocation, args []string) (err error) {
	synopsis := notifyChannelsSynopsis
	var channel string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "replay":
			return a.notifyReplay(inv, args[1:])
		case "channels":
			args = args[1:]
		case "test":
			synopsis = notifyTestSynopsis
			args = args[1:]
			escaped := len(args) > 0 && args[0] == "--"
			if escaped {
				args = args[1:]
			}
			if len(args) == 0 || (!escaped && strings.HasPrefix(args[0], "-")) || strings.TrimSpace(args[0]) == "" || strings.ContainsRune(args[0], 0) {
				return commandUsage("Notify test requires a valid channel name", synopsis)
			}
			channel, args = args[0], args[1:]
			// Global parsing stops at --. Accept a trailing --json after the literal channel.
			if escaped && len(args) == 1 && args[0] == "--json" {
				args = nil
				if !inv.JSON {
					inv.JSON = true
					defer func() {
						if err != nil {
							err = reportedExit(a.report(true, err))
						}
					}()
				}
			}
			if escaped && len(args) != 0 {
				return commandUsage("Invalid notify arguments", synopsis)
			}
		default:
			return commandUsage("Unknown notify command", notifyChannelsSynopsis+"\n       "+notifyTestSynopsis)
		}
	}

	flags := commandFlags("notify")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid notify arguments", synopsis)
	}

	method, path, timeout := http.MethodGet, "/v1/notify/channels", 15*time.Second
	var input any
	if channel != "" {
		method, path, timeout = http.MethodPost, "/v1/notify/test", 75*time.Second
		input = map[string]string{"channel": channel}
	}
	ctx, cancel := inv.v2CommandContext(timeout)
	defer cancel()
	data, err := a.CallV2LiveOnly(ctx, inv.Paths, false, method, path, input)
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, data)
	}

	var out strings.Builder
	if channel != "" {
		var result notify.TestSendResult
		if err := json.Unmarshal(data, &result); err != nil {
			return err
		}
		fmt.Fprintf(&out, "%s %s (event %s)", result.Channel, result.Status, result.EventID)
		if result.HTTPStatus != nil {
			fmt.Fprintf(&out, " HTTP %d", *result.HTTPStatus)
		}
		fmt.Fprintln(&out)
		if result.OfflineSnapshotStale {
			fmt.Fprintln(&out, "Offline snapshot is stale.")
		}
	} else {
		var result notify.NotifyChannelsResponse
		if err := json.Unmarshal(data, &result); err != nil {
			return err
		}
		for _, ch := range result.Channels {
			status := "disabled"
			if ch.Enabled {
				status = "enabled"
			}
			fmt.Fprintf(&out, "%s (%s, %s) pending=%d in_flight=%d confirmed=%d failed=%d unconfirmed=%d dropped=%d\n",
				ch.Name, ch.Type, status, ch.PendingDeliveries, ch.InFlightCount, ch.ConfirmedCount,
				ch.FailedCount, ch.UnconfirmedCount, ch.DroppedCount)
		}
		for _, rule := range result.Rules {
			fmt.Fprintf(&out, "Rule %s (%s) → %s\n", rule.Name, rule.MinSeverity, strings.Join(rule.Channels, ", "))
		}
	}
	_, err = fmt.Fprint(inv.Stdout, out.String())
	return err
}

func (a App) notifyReplay(inv Invocation, args []string) error {
	flags := commandFlags("notify replay")
	apply := flags.Bool("apply", false, "queue deliveries for still-open incidents")
	preview := flags.Bool("dry-run", false, "preview matching deliveries without sending (default)")
	if flags.Parse(args) != nil || flags.NArg() != 0 || (*apply && *preview) {
		return commandUsage("Invalid replay arguments", "hoopa notify replay [--dry-run | --apply] [--json]")
	}
	ctx, cancel := inv.v2CommandContext(15 * time.Second)
	defer cancel()
	data, err := a.CallV2LiveOnly(ctx, inv.Paths, false, http.MethodPost, "/v1/notify/replay", map[string]bool{"apply": *apply})
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, data)
	}
	var result notify.ReplayResult
	if err := json.Unmarshal(data, &result); err != nil {
		return err
	}
	action := "Preview (use --apply to queue)"
	if result.Applied {
		action = "Queued"
	}
	fmt.Fprintf(inv.Stdout, "%s %d deliveries, %d deferred\n", action, len(result.Deliveries), result.Deferred)
	for _, item := range result.Deliveries {
		fmt.Fprintf(inv.Stdout, "  %q → %q\n", item.EventID, item.Channel)
	}
	return nil
}
