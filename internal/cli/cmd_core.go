package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/store"
)

const (
	coreUsage          = "hoopa core <start|stop|restart|status|logs|geodata>"
	coreLogUsage       = "hoopa core logs [--lines N] [--level debug|info|warning|error] [--match <substr>] [--follow] [--direct-errors [--top N]] [--json]"
	geoDataFlags       = " [--direct | --route <name>] [--json]"
	geoDataRefreshHelp = "hoopa core geodata refresh [--enable | --disable] [--interval <sec>] [--auto-apply <true|false>] [--geoip-url <url>] [--geosite-url <url>] [--direct | --route <name>] [--json]"
)

func coreSynopsis(operation, sub string) string {
	switch operation {
	case "start", "stop", "restart", "status":
		return "hoopa core " + operation + " [--json]"
	case "logs":
		return coreLogUsage
	case "geodata":
		if sub == "refresh" {
			return geoDataRefreshHelp
		}
		if sub != "check" && sub != "download" {
			sub = "<check|download|refresh>"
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
	lines := flags.Int("lines", 0, "number of recent lines")
	follow := flags.Bool("follow", false, "follow new log lines")
	level := flags.String("level", "", "minimum log level (debug|info|warning|error)")
	match := flags.String("match", "", "case-insensitive substring filter")
	directErrors := flags.Bool("direct-errors", false, "aggregate recent DIRECT dial error hosts")
	top := flags.Int("top", core.DefaultDirectErrorTop, "limit aggregated DIRECT error hosts")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid core logs arguments", coreLogUsage)
	}
	var linesSet, levelSet, matchSet bool
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "lines":
			linesSet = true
		case "level":
			levelSet = true
		case "match":
			matchSet = true
		}
	})
	if *directErrors && *follow {
		return commandUsage("Cannot combine --direct-errors with --follow", coreLogUsage)
	}
	if *directErrors && (levelSet || matchSet) {
		return commandUsage("Cannot combine --direct-errors with --level or --match", coreLogUsage)
	}
	lineCount := *lines
	if !linesSet {
		if *directErrors {
			lineCount = core.DefaultDirectErrorLines
		} else {
			lineCount = core.DefaultLogLines
		}
	}
	if lineCount < 1 || lineCount > core.MaxLogLines {
		return commandUsage("Expected --lines between 1 and 5000", coreLogUsage)
	}
	if *top < 1 || *top > core.MaxDirectErrorTop {
		return commandUsage("Expected --top between 1 and 200", coreLogUsage)
	}
	normalizedLevel, err := core.ParseLogLevel(*level)
	if err != nil {
		return commandUsage(err.Error(), coreLogUsage)
	}
	if len(*match) > 256 {
		return commandUsage("--match must be at most 256 bytes", coreLogUsage)
	}
	client, err := a.openControlClient(inv.Paths)
	if err != nil {
		return err
	}
	query := url.Values{
		"lines": {strconv.Itoa(lineCount)},
	}
	if *directErrors {
		query.Set("mode", "direct_errors")
		query.Set("top", strconv.Itoa(*top))
	} else {
		query.Set("follow", strconv.FormatBool(*follow))
		if normalizedLevel != "" {
			query.Set("level", normalizedLevel)
		}
		if *match != "" {
			query.Set("match", *match)
		}
	}
	path := withQuery("/v1/core/logs", query)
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
	if *directErrors {
		var reply struct {
			DirectErrors []core.DirectDialErrorSummary `json:"direct_errors"`
			LinesScanned int                           `json:"lines_scanned"`
		}
		if err := json.Unmarshal(data, &reply); err != nil {
			return err
		}
		if len(reply.DirectErrors) == 0 {
			_, err = fmt.Fprintf(inv.Stdout, "No recent DIRECT dial errors found (scanned up to %d warning/error lines)\n", reply.LinesScanned)
			return err
		}
		tw := opsTable(inv.Stdout)
		fmt.Fprintln(tw, "HOST\tCOUNT\tLAST SEEN\tLAST ERROR")
		for _, item := range reply.DirectErrors {
			seen := item.LastSeen
			if seen == "" {
				seen = "-"
			}
			fmt.Fprintf(tw, "%s\t%d\t%s\t%s\n", opsCell(item.Host), item.Count, opsCell(seen), opsCell(item.LastError))
		}
		return tw.Flush()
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
	if len(args) == 0 || (args[0] != "check" && args[0] != "download" && args[0] != "refresh") {
		return commandUsage("Expected geodata check, download, or refresh", coreSynopsis("geodata", ""))
	}
	op := args[0]
	if op == "refresh" {
		return a.coreGeoDataRefresh(inv, args[1:])
	}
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

func (a App) coreGeoDataRefresh(inv Invocation, args []string) error {
	if len(args) == 0 {
		view, err := core.GetGeoDataRefresh(inv.Paths)
		return writeGeoDataRefresh(inv, view, err)
	}
	flags := commandFlags("core geodata refresh")
	enable := flags.Bool("enable", false, "enable scheduled GeoData refresh")
	disable := flags.Bool("disable", false, "disable scheduled GeoData refresh")
	interval := flags.String("interval", "", "refresh interval in seconds (300..2592000)")
	autoApply := flags.String("auto-apply", "", "automatically apply when GeoData changes (true|false)")
	geoIPURL := flags.String("geoip-url", "", "GeoIP download URL")
	geoSiteURL := flags.String("geosite-url", "", "GeoSite download URL")
	fetch := addFetchFlags(flags)
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid GeoData refresh arguments", geoDataRefreshHelp)
	}
	hasEnable, hasDisable := flagPresent(flags, "enable"), flagPresent(flags, "disable")
	if hasEnable && hasDisable {
		return commandUsage("--enable and --disable are mutually exclusive", geoDataRefreshHelp)
	}
	mode, err := fetch.mode(flags, geoDataRefreshHelp)
	if err != nil {
		return err
	}
	var update core.GeoDataRefreshUpdate
	if hasEnable && *enable {
		v := true
		update.Enabled = &v
	} else if hasDisable && *disable {
		v := false
		update.Enabled = &v
	}
	if flagPresent(flags, "interval") {
		n, err := strconv.Atoi(*interval)
		if err != nil {
			return commandUsage("--interval must be an integer between 300 and 2592000", geoDataRefreshHelp)
		}
		update.IntervalSec = &n
	}
	if flagPresent(flags, "auto-apply") {
		v, err := strconv.ParseBool(*autoApply)
		if err != nil {
			return commandUsage("--auto-apply must be true or false", geoDataRefreshHelp)
		}
		update.AutoApply = &v
	}
	if flagPresent(flags, "geoip-url") {
		update.SetGeoIPURL = true
		update.GeoIPURL = *geoIPURL
	}
	if flagPresent(flags, "geosite-url") {
		update.SetGeoSiteURL = true
		update.GeoSiteURL = *geoSiteURL
	}
	if mode.Mode != "" {
		update.SetFetch = true
		update.Fetch = mode
	}
	view, err := core.SetGeoDataRefresh(inv.Paths, update)
	return writeGeoDataRefresh(inv, view, err)
}

func writeGeoDataRefresh(inv Invocation, view core.GeoDataRefreshView, err error) error {
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, view)
	}
	state := "disabled"
	if view.Enabled {
		state = "enabled"
	}
	fetch := view.Fetch.Mode
	if fetch == "route" && view.Fetch.Route != "" {
		fetch += " " + view.Fetch.Route
	}
	note := ""
	if view.AutoApply {
		note = " (note: GeoData changes restart Mihomo)"
	}
	_, err = fmt.Fprintf(inv.Stdout, "GeoData refresh %s (interval %ds, auto_apply %t, fetch %s)%s\n",
		state, view.IntervalSec, view.AutoApply, fetch, note)
	return err
}
