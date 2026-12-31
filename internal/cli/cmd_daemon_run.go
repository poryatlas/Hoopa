package cli

import (
	"context"
	"flag"
	"os"
	"os/signal"
	"syscall"

	"github.com/poryatlas/hoopa/internal/daemon"
	"github.com/poryatlas/hoopa/internal/store"
)

const (
	daemonUsage     = "hoopa daemon <run|status|stop>"
	daemonRunUsage  = "hoopa daemon run [--listen <addr>]"
	daemonStopUsage = "hoopa daemon stop [--with-core]"
)

func daemonRun(inv Invocation, args []string) error {
	flags := commandFlags("daemon run")
	listen := flags.String("listen", "", "loopback listen address")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid daemon run arguments", daemonRunUsage)
	}
	provided := false
	flags.Visit(func(f *flag.Flag) { provided = provided || f.Name == "listen" })
	listenAddr := ""
	if provided {
		addr, err := store.ParseLoopbackAddrPort(*listen)
		if err != nil {
			return err
		}
		listenAddr = addr.String()
	}
	parent := inv.signalContext
	if parent == nil {
		parent = context.Background()
	}
	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	return daemon.Run(ctx, inv.Paths, daemon.Options{Listen: listenAddr})
}
