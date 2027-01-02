package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

const watchUsage = "hoopa watch [--interval <dur>] [--route <r>] [--json]"

var errStreamInterrupted = fmt.Errorf("stream interrupted: %w", context.Canceled)

type watchRoute struct {
	Name            string  `json:"name"`
	Status          string  `json:"status"`
	LiveNode        *string `json:"live_node"`
	EffectiveNode   string  `json:"effective_node"`
	SelectionSynced bool    `json:"selection_synced"`
}

type watchSnapshot struct {
	Generation uint64       `json:"generation"`
	Routes     []watchRoute `json:"routes"`
	connectionList
}

func (a App) watchCommand(inv Invocation, args []string) error {
	flags := commandFlags("watch")
	interval := flags.Duration("interval", 2*time.Second, "refresh interval")
	name := flags.String("route", "", "filter by route")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *interval <= 0 || (*name != "" && store.ValidateRouteName(*name) != nil) {
		return commandUsage("Expected a positive interval and optional route name", watchUsage)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	ctx, stop := commandContext(0)
	defer stop()
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		snapshot, err := readWatchSnapshot(ctx, client, *name)
		if ctx.Err() != nil {
			return errStreamInterrupted
		}
		if err != nil {
			return err
		}
		if err := printWatchSnapshot(inv, snapshot); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return errStreamInterrupted
		case <-ticker.C:
		}
	}
}

func readWatchSnapshot(ctx context.Context, client *controlClient, name string) (watchSnapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var snapshot watchSnapshot
	data, err := client.call(ctx, http.MethodGet, "/v1/routes", nil)
	if err != nil {
		return snapshot, err
	}
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return snapshot, err
	}
	params := url.Values{}
	if name != "" {
		params.Set("route", name)
		kept := snapshot.Routes[:0]
		for _, row := range snapshot.Routes {
			if row.Name == name {
				kept = append(kept, row)
			}
		}
		snapshot.Routes = kept
	}
	data, err = client.call(ctx, http.MethodGet, withQuery(connectionsAPI, params), nil)
	if err != nil {
		var info *store.ErrorInfo
		if errors.As(err, &info) && info.Code == "core_stopped" {
			snapshot.Connections = []connectionRow{}
			return snapshot, nil
		}
		return snapshot, err
	}
	err = json.Unmarshal(data, &snapshot.connectionList)
	return snapshot, err
}

func printWatchSnapshot(inv Invocation, snapshot watchSnapshot) error {
	if inv.JSON {
		return WriteEvent(inv.Stdout, map[string]any{
			"generation": snapshot.Generation, "routes": snapshot.Routes, "connections": snapshot.Connections,
			"download_total": snapshot.DownloadTotal, "upload_total": snapshot.UploadTotal,
		})
	}
	if _, err := fmt.Fprintf(inv.Stdout, "\nGeneration %d\n", snapshot.Generation); err != nil {
		return err
	}
	table := opsTable(inv.Stdout)
	fmt.Fprintln(table, "ROUTE\tSTATUS\tLIVE\tEFFECTIVE\tSYNCED")
	for _, row := range snapshot.Routes {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%t\n", opsCell(row.Name), opsCell(row.Status), liveCell(row.LiveNode),
			opsCell(row.EffectiveNode), row.SelectionSynced)
	}
	if err := table.Flush(); err != nil {
		return err
	}
	return printConnections(inv.Stdout, snapshot.Connections)
}
