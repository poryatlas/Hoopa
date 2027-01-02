package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

const (
	breakerUsage      = "hoopa breaker <list|reset> [args...]"
	breakerListUsage  = "hoopa breaker list [--offline] [--json]"
	breakerResetUsage = "hoopa breaker reset <target> [--json]"
)

func breakerSynopsis(op string) string {
	switch op {
	case "list":
		return breakerListUsage
	case "reset":
		return breakerResetUsage
	default:
		return breakerUsage
	}
}

func (a App) breakerCommand(inv Invocation, args []string) error {
	if len(args) == 0 {
		return commandUsage("Expected a breaker operation", breakerUsage)
	}
	op, rest := args[0], args[1:]
	switch op {
	case "list":
		flags := commandFlags("breaker list")
		offline := flags.Bool("offline", false, "read persisted breaker state without daemon")
		if err := flags.Parse(rest); err != nil || flags.NArg() != 0 {
			return commandUsage("Invalid breaker list arguments", breakerListUsage)
		}
		var payload struct {
			GuardrailsEnabled *bool                 `json:"guardrails_enabled,omitempty"`
			Action            string                `json:"action,omitempty"`
			Breakers          []store.ActiveBreaker `json:"breakers"`
		}
		if *offline {
			state, err := store.OpenRootReadOnly(inv.Paths.StateDir)
			var st store.BreakerState
			switch {
			case err == nil:
				st, err = store.ReadBreakers(state)
				state.Close()
				if err != nil {
					return err
				}
			case errors.Is(err, fs.ErrNotExist):
				st = store.BreakerState{SchemaVersion: store.SchemaVersion, Breakers: map[string]store.ActiveBreaker{}}
			default:
				return err
			}
			now := time.Now().UTC()
			payload.Breakers = make([]store.ActiveBreaker, 0, len(st.Breakers))
			breakerKeys := make([]string, 0, len(st.Breakers))
			for k := range st.Breakers {
				breakerKeys = append(breakerKeys, k)
			}
			sort.Strings(breakerKeys)
			for _, k := range breakerKeys {
				b := st.Breakers[k]
				if !b.ExpiresAt.IsZero() && !now.Before(b.ExpiresAt) {
					continue
				}
				payload.Breakers = append(payload.Breakers, b)
			}
			if inv.JSON {
				return WriteSuccess(inv.Stdout, payload)
			}
		} else {
			client, err := a.openControlClient(inv.Paths)
			if err != nil {
				return err
			}
			ctx, cancel := commandContext(15 * time.Second)
			defer cancel()
			data, err := client.call(ctx, http.MethodGet, "/v1/breakers", nil)
			if err != nil {
				return err
			}
			if inv.JSON {
				return WriteSuccess(inv.Stdout, data)
			}
			if err := json.Unmarshal(data, &payload); err != nil {
				return err
			}
		}
		if len(payload.Breakers) == 0 {
			_, err := fmt.Fprintln(inv.Stdout, "No active circuit breakers")
			return err
		}
		tw := opsTable(inv.Stdout)
		fmt.Fprintln(tw, "TARGET\tREASON\tEXPIRES AT\tWINDOW BYTES\tTOP DOMAIN")
		for _, b := range payload.Breakers {
			topDomain := "-"
			if len(b.TopDomains) > 0 {
				topDomain = fmt.Sprintf("%s (%s)", b.TopDomains[0].Key, formatUsageBytes(b.TopDomains[0].TotalBytes, false))
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
				opsCell(b.Target), opsCell(b.Reason), b.ExpiresAt.UTC().Format(time.RFC3339),
				formatUsageBytes(b.WindowBytes, false), opsCell(topDomain))
		}
		return tw.Flush()

	case "reset":
		if len(rest) != 1 || strings.HasPrefix(rest[0], "-") || strings.TrimSpace(rest[0]) == "" {
			return commandUsage("breaker reset requires a target (e.g. pool:us-auto or route:ssh-pin)", breakerResetUsage)
		}
		target := strings.TrimSpace(rest[0])
		client, err := a.openControlClient(inv.Paths)
		if err != nil {
			return err
		}
		ctx, cancel := commandContext(30 * time.Second)
		defer cancel()
		data, err := client.call(ctx, http.MethodPost, "/v1/breakers/"+url.PathEscape(target)+"/reset", struct{}{})
		if err != nil {
			return err
		}
		if inv.JSON {
			return WriteSuccess(inv.Stdout, data)
		}
		var reply struct {
			Reset   string `json:"reset"`
			Applied bool   `json:"applied"`
		}
		if err := json.Unmarshal(data, &reply); err != nil {
			return err
		}
		_, err = fmt.Fprintf(inv.Stdout, "Reset circuit breaker %s (applied=%t)\n", opsCell(reply.Reset), reply.Applied)
		return err

	default:
		return commandUsage("Unknown breaker operation", breakerUsage)
	}
}
