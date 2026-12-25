package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

const (
	connsUsage     = "hoopa conns <list|close|close-all> [args...]"
	connectionsAPI = "/v1/connections"
)

func connsSynopsis(op string) string {
	switch op {
	case "list", "close-all":
		return "hoopa conns " + op + " [--route <r>] [--pool <p>] [--host <h>] [--json]"
	case "close":
		return "hoopa conns close <id> [--json]"
	default:
		return connsUsage
	}
}

type connectionRow struct {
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

type connectionList struct {
	DownloadTotal uint64          `json:"download_total"`
	UploadTotal   uint64          `json:"upload_total"`
	Connections   []connectionRow `json:"connections"`
}

func (a App) connsCommand(inv Invocation, args []string) error {
	if len(args) == 0 {
		return commandUsage("Expected a connection operation", connsUsage)
	}
	op := args[0]
	method, path := http.MethodDelete, connectionsAPI
	switch op {
	case "list", "close-all":
		flags := commandFlags("conns " + op)
		params := url.Values{}
		flags.Func("route", "filter by route", func(name string) error {
			if err := store.ValidateRouteName(name); err != nil {
				return err
			}
			params.Set("route", name)
			return nil
		})
		flags.Func("pool", "filter by pool", func(name string) error {
			if err := store.ValidateRouteName(name); err != nil {
				return err
			}
			params.Set("pool", name)
			return nil
		})
		flags.Func("host", "filter by destination host", func(host string) error {
			if host == "" {
				return commandUsage("Host filter is empty", connsSynopsis(op))
			}
			params.Set("host", host)
			return nil
		})
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return commandUsage("Invalid connection filter or argument", connsSynopsis(op))
		}
		if op == "list" {
			method = http.MethodGet
		}
		path = withQuery(path, params)
	case "close":
		if len(args) != 2 || args[1] == "" {
			return commandUsage("Expected a connection ID", connsSynopsis(op))
		}
		path += "/" + url.PathEscape(args[1])
	default:
		return commandUsage("Unknown connection operation", connsUsage)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	ctx, cancel := commandContext(65 * time.Second)
	defer cancel()
	data, err := client.call(ctx, method, path, nil)
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, data)
	}
	switch op {
	case "list":
		var list connectionList
		if err := json.Unmarshal(data, &list); err != nil {
			return err
		}
		return printConnections(inv.Stdout, list.Connections)
	case "close":
		_, err := fmt.Fprintf(inv.Stdout, "Close requested for %s\n", opsCell(args[1]))
		return err
	default:
		var result struct {
			Matched   int      `json:"matched_count"`
			Requested int      `json:"requested_count"`
			Failed    []string `json:"failed_ids"`
			Remaining int      `json:"remaining_matched_count"`
		}
		if err := json.Unmarshal(data, &result); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(inv.Stdout, "Matched %d, requested %d, remaining %d\n", result.Matched, result.Requested, result.Remaining); err != nil {
			return err
		}
		for _, id := range result.Failed {
			if _, err := fmt.Fprintf(inv.Stdout, "Close failed for %s\n", opsCell(id)); err != nil {
				return err
			}
		}
		return nil
	}
}

func printConnections(w io.Writer, rows []connectionRow) error {
	hasPool := false
	for _, row := range rows {
		if row.Pool != "" {
			hasPool = true
			break
		}
	}
	table := opsTable(w)
	if hasPool {
		fmt.Fprintln(table, "ID\tROUTE\tPOOL\tSOURCE\tDESTINATION\tNETWORK\tRULE\tUP (B)\tDOWN (B)")
		for _, row := range rows {
			fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\n", opsCell(row.ID), opsCell(row.Route), opsCell(row.Pool), opsCell(row.Source),
				opsCell(row.Destination), opsCell(row.Network), opsCell(row.Rule), row.Upload, row.Download)
		}
	} else {
		fmt.Fprintln(table, "ID\tROUTE\tSOURCE\tDESTINATION\tNETWORK\tRULE\tUP (B)\tDOWN (B)")
		for _, row := range rows {
			fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\n", opsCell(row.ID), opsCell(row.Route), opsCell(row.Source),
				opsCell(row.Destination), opsCell(row.Network), opsCell(row.Rule), row.Upload, row.Download)
		}
	}
	return table.Flush()
}
