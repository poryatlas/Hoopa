package cli

import (
	"fmt"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
)

const telemetryUsage = "hoopa telemetry check | backup [--dry-run] | restore [--from <backup-id>] [--dry-run | --apply] [--json]"

func (a App) telemetryCommand(inv Invocation, args []string) error {
	if len(args) == 0 {
		return commandUsage("Expected a telemetry operation", telemetryUsage)
	}
	flags := commandFlags("telemetry " + args[0])
	var dry, apply bool
	var from string
	switch args[0] {
	case "check":
	case "backup":
		flags.BoolVar(&dry, "dry-run", false, "check before backing up private telemetry files")
	case "restore":
		flags.BoolVar(&dry, "dry-run", false, "preview recovery from a verified telemetry-ro.db (default)")
		flags.BoolVar(&apply, "apply", false, "back up originals and replace a damaged live database")
		flags.StringVar(&from, "from", "", "use the snapshot in this local backup ID")
	default:
		return commandUsage("Unknown telemetry operation", telemetryUsage)
	}
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || dry && apply {
		return commandUsage("Invalid telemetry arguments", telemetryUsage)
	}
	ctx, cancel := inv.v2CommandContext(5 * time.Minute)
	defer cancel()
	r, err := meter.Maintenance(ctx, inv.Paths, args[0], from, apply || (args[0] == "backup" && !dry))
	if err != nil {
		return err
	}
	if inv.JSON {
		if err := WriteSuccess(inv.Stdout, r); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(inv.Stdout, "Input telemetry.db=%s telemetry-ro.db=%s breakers=%s\n", r.Live, r.Snapshot, r.Breakers)
		if r.Backup != "" {
			fmt.Fprintf(inv.Stdout, "Private backup in state/%s/\n", r.Backup)
		}
		if r.GapStart != nil {
			fmt.Fprintf(inv.Stdout, "Possible metering gap %s to %s. Restored queued notifications become unconfirmed.\n", r.GapStart.Format(time.RFC3339), r.GapEnd.Format(time.RFC3339))
		}
		switch {
		case r.Operation == "check" && r.Live == "ok" && r.Snapshot != "ok":
			fmt.Fprintln(inv.Stdout, "Back up first, then restart the daemon to republish the read-only snapshot.")
		case r.Operation == "check" && r.Live == "corrupt":
			fmt.Fprintln(inv.Stdout, "Run hoopa telemetry backup, then preview hoopa telemetry restore.")
		case r.Operation == "restore" && r.Applied:
			fmt.Fprintln(inv.Stdout, "Restored telemetry.db. Restart the daemon to publish a fresh snapshot.")
		case r.Operation != "check" && !r.Applied:
			fmt.Fprintln(inv.Stdout, "Preview only. No files changed.")
		}
	}
	if r.Operation == "check" && !(r.Live == "missing" && r.Snapshot == "missing") && (r.Live != "ok" || r.Snapshot != "ok" || r.Breakers == "unknown") {
		return reportedExit(ExitRuntime)
	}
	return nil
}
