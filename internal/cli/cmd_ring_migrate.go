package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/store"
)

const ringMigrateUsage = "hoopa ring migrate (--dry-run | --apply) [--coexistence-route ROUTE=auto|off]... [--magic-dns-suffix SUFFIX] [--json]"

// runRingMigrate is the standalone entry point. Use the normal App parser for
// global flags, signal handling and the v2 error envelope.
func runRingMigrate(a *App, args []string) int {
	local := *a
	local.Commands = map[string]Command{"ring": a.ringMigrate}
	return local.Run(append([]string{"ring"}, args...))
}

func (a App) ringMigrate(inv Invocation, args []string) error {
	f := commandFlags("ring migrate")
	dry := f.Bool("dry-run", false, "inspect legacy cleanup and preview conversion")
	apply := f.Bool("apply", false, "convert the stopped workspace offline")
	o := ring.ScanOptions{Paths: inv.Paths, CoexistenceRoutes: map[string]string{}}
	f.StringVar(&o.MagicDNSSuffix, "magic-dns-suffix", "", "explicit MagicDNS suffix")
	invalidChoice := false
	f.Func("coexistence-route", "ROUTE=auto|off", func(value string) error {
		name, choice, ok := strings.Cut(value, "=")
		_, dup := o.CoexistenceRoutes[name]
		if !ok || name == "" || dup {
			invalidChoice = true
		}
		o.CoexistenceRoutes[name] = choice
		return nil
	})
	if duplicateRingFlags(args, "dry-run", "apply", "magic-dns-suffix") || f.Parse(args) != nil || f.NArg() != 0 || *dry == *apply || flagPresent(f, "dry-run") == flagPresent(f, "apply") {
		return commandUsage("Choose exactly one migration operation", ringMigrateUsage)
	}
	if invalidChoice {
		return &store.ErrorInfo{Code: "invalid_reference", ExitCode: ExitValidation, Message: "Choose auto or off exactly once for each affected route."}
	}
	ctx, cancel := inv.v2CommandContext(2 * time.Minute)
	defer cancel()
	var r ring.MigrationReport
	var err error
	if *apply {
		r, err = ring.ApplyLegacyMigration(ctx, o)
	} else {
		lock, e := inv.Paths.LockConfigReadOnly(ctx)
		if e != nil {
			return &store.ErrorInfo{Code: "legacy_serve_unverified", ExitCode: ExitValidation, Message: "Cannot verify the private configuration."}
		}
		defer lock.Close()
		r, err = ring.ScanLegacyWorkspace(ctx, o)
	}
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return errors.New("migration could not finish safely. Check private storage and retry with the same options")
	}
	if !inv.JSON {
		for _, item := range r.Preview {
			fmt.Fprintf(inv.Stdout, "%s  %s  %s\n", item.Field, item.Action, item.Summary)
		}
		for _, b := range r.Blockers {
			fmt.Fprintf(inv.Stdout, "%s  %s  %s\n", b.Code, b.Field, b.Message)
		}
	}
	if !r.Ready {
		code := "migration_required"
		if len(r.Blockers) > 0 {
			code = r.Blockers[0].Code
			for _, b := range r.Blockers {
				if b.Code == "invalid_reference" {
					code = b.Code
					break
				}
			}
		}
		return &store.ErrorInfo{Code: code, ExitCode: ExitValidation, Message: "Resolve migration blockers before enabling Ring.", Details: map[string]any{"report": r}}
	}
	if inv.JSON {
		return writeJSON(inv.Stdout, envelope{SchemaVersion: "v2", OK: true, Data: r})
	}
	if *apply && r.LegacyPresent != nil && *r.LegacyPresent {
		_, err = fmt.Fprintln(inv.Stdout, "Migration committed. Ring remains stopped.")
	} else {
		_, err = fmt.Fprintln(inv.Stdout, "Migration checks passed.")
	}
	return err
}
