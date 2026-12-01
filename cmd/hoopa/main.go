package main

import (
	"fmt"
	"os"

	"github.com/poryatlas/hoopa/internal/cli"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "_core-launch" {
		err := core.RunLaunchHelper(os.Args[2:])
		fmt.Fprintln(os.Stderr, "Mihomo launch failed:", err)
		os.Exit(cli.ExitValidation)
	}
	store.InitProcessUmask()
	if len(os.Args) > 1 && os.Args[1] == "_log-sink" {
		if err := core.RunLogSink(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, store.Redact(err.Error()))
			os.Exit(cli.ExitRuntime)
		}
		return
	}
	app := cli.App{
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Exec: platform.Exec,
		PeerVerify: platform.VerifyTCPPeer, WaitProcessExit: platform.PollPidfd,
		TaintAlive: platform.TaintAlive,
		OpenCoreLiveness: func(state *store.Root) route.LocalCoreLiveness {
			return platform.LocalCoreLiveness{State: state}
		},
	}
	os.Exit(app.Run(os.Args[1:]))
}
