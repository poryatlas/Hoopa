package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/store"
)

const (
	coreUsage    = "hoopa core <start|stop|restart|status|logs|geodata>"
	coreLogUsage = "hoopa core logs [--lines N] [--follow] [--json]"
	geoDataFlags = " [--direct | --route <name>] [--json]"
)

func coreSynopsis(operation, sub string) string {
	switch operation {
	case "start", "stop", "restart", "status":
		return "hoopa core " + operation + " [--json]"
	case "logs":
		return coreLogUsage
	case "geodata":
		if sub != "check" && sub != "download" {
			sub = "<check|download>"
		}
		return "hoopa core geodata " + sub + geoDataFlags
	}
	return coreUsage
}

func (a App) coreCommand(inv Invocation, args []string) error {
	if len(args) == 0 {
		return commandUsage("A core operation is required", coreUsage)
	}
	op, rest := args[0], args[1:]
	method, input := http.MethodPost, any(struct{}{})
	switch op {
	case "logs":
		return a.coreLogs(inv, rest)
	case "geodata":
		return a.coreGeoData(inv, rest)
	case "status":
		method, input = http.MethodGet, nil
	case "start", "stop", "restart":
	default:
		return commandUsage("Unknown core operation", coreUsage)
	}
	if len(rest) != 0 {
		return commandUsage("Unexpected core operation arguments", coreSynopsis(op, ""))
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	ctx, cancel := commandContext(120 * time.Second)
	defer cancel()
	data, err := client.call(ctx, method, "/v1/core/"+op, input)
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, data)
	}
	return printCoreResult(inv.Stdout, op, data)
}

func printCoreResult(w io.Writer, op string, data json.RawMessage) error {
	var result struct {
		Action      string `json:"action"`
		State       string `json:"state"`
		PID         int    `json:"pid"`
		Controller  string `json:"controller_listen"`
		Version     string `json:"version"`
		Starts      int    `json:"starts"`
		Reloads     int    `json:"reloads"`
		Generation  uint64 `json:"generation"`
		SnapshotID  string `json:"snapshot_id"`
		SinkDrained bool   `json:"log_sink_drained"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return err
	}
	var err error
	switch op {
	case "status":
		if result.PID == 0 {
			_, err = fmt.Fprintf(w, "Core %s (generation %d)\n", result.State, result.Generation)
		} else {
			_, err = fmt.Fprintf(w, "Core %s (PID %d, controller %s, generation %d)\n",
				result.State, result.PID, result.Controller, result.Generation)
		}
		if err == nil && result.Version != "" {
			_, err = fmt.Fprintln(w, "Mihomo", store.Redact(result.Version))
		}
	case "stop":
		_, err = fmt.Fprintf(w, "Core %s (generation %d, log sink drained: %t)\n", result.Action, result.Generation, result.SinkDrained)
	default:
		_, err = fmt.Fprintf(w, "Core %s on snapshot %s (%d starts, %d reloads)\n",
			result.Action, result.SnapshotID, result.Starts, result.Reloads)
	}
	return err
}

func (a App) coreLogs(inv Invocation, args []string) error {
	flags := commandFlags("core logs")
	lines := flags.Int("lines", core.DefaultLogLines, "number of recent lines")
	follow := flags.Bool("follow", false, "follow new log lines")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *lines < 1 || *lines > core.MaxLogLines {
		return commandUsage("Expected --lines between 1 and 5000", coreLogUsage)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/v1/core/logs?lines=%d&follow=%t", *lines, *follow)
	if *follow {
		ctx, cancel := commandContext(0)
		defer cancel()
		err := followCoreLogs(ctx, inv, client, path)
		if errors.Is(ctx.Err(), context.Canceled) {
			return errStreamInterrupted
		}
		return err
	}
	ctx, cancel := commandContext(15 * time.Second)
	defer cancel()
	data, err := client.call(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, data)
	}
	var recent struct {
		Lines []string `json:"lines"`
	}
	if err := json.Unmarshal(data, &recent); err != nil {
		return err
	}
	for _, line := range recent.Lines {
		if _, err := fmt.Fprintln(inv.Stdout, store.Redact(line)); err != nil {
			return err
		}
	}
	return nil
}

func followCoreLogs(ctx context.Context, inv Invocation, client *controlClient, path string) error {
	reply, err := client.request(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusOK {
		_, err := readControlReply(ctx, reply)
		return err
	}
	if reply.Header.Get("Content-Type") != "application/x-ndjson" {
		return errors.New("daemon returned an invalid core log stream")
	}
	decoder := json.NewDecoder(reply.Body)
	for {
		var event struct {
			SchemaVersion string           `json:"schema_version"`
			Type          string           `json:"type"`
			Line          *string          `json:"line"`
			Error         *store.ErrorInfo `json:"error"`
		}
		if err := decoder.Decode(&event); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if event.SchemaVersion == store.SchemaVersion && event.Type == "error" && event.Error != nil {
			return event.Error
		}
		if event.SchemaVersion != store.SchemaVersion || event.Type != "log" || event.Line == nil {
			return errors.New("daemon returned an invalid core log event")
		}
		if inv.JSON {
			err = WriteEvent(inv.Stdout, map[string]any{"type": event.Type, "line": *event.Line})
		} else {
			_, err = fmt.Fprintln(inv.Stdout, store.Redact(*event.Line))
		}
		if err != nil {
			return err
		}
	}
}

func (a App) coreGeoData(inv Invocation, args []string) error {
	if len(args) == 0 || (args[0] != "check" && args[0] != "download") {
		return commandUsage("Expected geodata check or download", coreSynopsis("geodata", ""))
	}
	op := args[0]
	usage := coreSynopsis("geodata", op)
	flags := commandFlags("core geodata " + op)
	fetchFlags := addFetchFlags(flags)
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid GeoData arguments", usage)
	}
	mode, err := fetchFlags.mode(flags, usage)
	if err != nil {
		return err
	}
	var files []core.GeoDataStatus
	if op == "check" {
		files, err = core.CheckGeoData(inv.Paths)
	} else {
		ctx, cancel := commandContext(75 * time.Second)
		defer cancel()
		lock, err := inv.Paths.LockConfigContext(ctx, false)
		if err != nil {
			return err
		}
		cfg, err := lock.LoadConfig()
		lock.Close()
		if err != nil {
			return err
		}
		files, err = core.DownloadGeoData(ctx, inv.Paths, a.explicitFetcher(inv.Paths), cfg.Core.GeoDataSources, mode)
		if err != nil {
			return err
		}
	}
	data := map[string]any{"files": files}
	if err != nil {
		if len(files) != 0 && errors.Is(err, store.ErrValidation) {
			return store.ControlError("validation_failed", err.Error(), data)
		}
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, data)
	}
	for _, f := range files {
		if _, err := fmt.Fprintf(inv.Stdout, "%s valid at %s\n", f.Name, store.Redact(f.Path)); err != nil {
			return err
		}
	}
	return nil
}
