// Command hoopa-ring is the optional, independently installed Tailnet companion
// plugin for Hoopa. It communicates strictly over private UDS endpoints
// bootstrapped via inherited file descriptors and exposes zero host TCP proxy
// or management listeners.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/backend"
	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	_ "tailscale.com/feature/relayserver"
)

const (
	// ProtocolVersion is the private Hoopa Ring IPC protocol version.
	ProtocolVersion = ipc.Protocol
	// UpstreamTailscaleVersion is the pinned tailscale.com module version.
	UpstreamTailscaleVersion = ipc.Upstream
)

// Build metadata injected at link time by release packaging scripts.
var (
	Version   = "0.2.2"
	Revision  = "unknown"
	BuildTags = ""
)

type versionMetadata struct {
	Name            string   `json:"name"`
	Version         string   `json:"version"`
	Revision        string   `json:"revision"`
	ProtocolVersion int      `json:"protocol_version"`
	Upstream        string   `json:"upstream"`
	BuildTags       string   `json:"build_tags"`
	Platform        string   `json:"platform"`
	Go              string   `json:"go"`
	Capabilities    []string `json:"capabilities"`
}

func currentMetadata() versionMetadata {
	rev := Revision
	if rev == "" || rev == "unknown" {
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, s := range info.Settings {
				if s.Key == "vcs.revision" && s.Value != "" {
					rev = s.Value
					break
				}
			}
		}
	}
	return versionMetadata{
		Name:            "hoopa-ring",
		Version:         Version,
		Revision:        rev,
		ProtocolVersion: ProtocolVersion,
		Upstream:        UpstreamTailscaleVersion,
		BuildTags:       BuildTags,
		Platform:        runtime.GOOS + "/" + runtime.GOARCH,
		Go:              runtime.Version(),
		Capabilities:    ipc.CapabilitiesList,
	}
}

func validateRelayGuardFlags(goos string, lab, labRelayGuard, daemonSleepGuard bool) error {
	if labRelayGuard && !lab {
		return errors.New("hoopa-ring: -lab-relay-guard requires -lab-mode")
	}
	if daemonSleepGuard && goos != "linux" {
		return errors.New("hoopa-ring: -daemon-sleep-guard is only supported on linux")
	}
	return nil
}

func relayGuardFunc(goos string, lab, labRelayGuard, daemonSleepGuard bool) func() bool {
	return func() bool {
		return (lab && labRelayGuard) || (goos == "linux" && daemonSleepGuard)
	}
}

func main() {
	var (
		showVersion  bool
		showJSON     bool
		showProtocol bool
	)
	fs := flag.NewFlagSet("hoopa-ring", flag.ContinueOnError)
	fs.BoolVar(&showVersion, "version", false, "print plugin version metadata")
	fs.BoolVar(&showJSON, "json", false, "format version metadata as JSON")
	fs.BoolVar(&showProtocol, "protocol", false, "print private IPC protocol version")
	fd := fs.Int("bootstrap-fd", 3, "inherited one-time bootstrap pipe")
	dir := fs.String("socket-dir", "", "verified private instance directory")
	lab := fs.Bool("lab-mode", false, "require authenticated loopback lab control configuration")
	labRelayGuard := fs.Bool("lab-relay-guard", false, "allow lab-only synthetic Relay pre-sleep guard (requires -lab-mode)")
	daemonSleepGuard := fs.Bool("daemon-sleep-guard", false, "attest daemon holds a verified Linux pre-sleep inhibit guard")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if err := validateRelayGuardFlags(runtime.GOOS, *lab, *labRelayGuard, *daemonSleepGuard); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	if showProtocol {
		fmt.Println(ProtocolVersion)
		return
	}
	if showVersion {
		meta := currentMetadata()
		if showJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetEscapeHTML(false)
			if err := enc.Encode(meta); err != nil {
				fmt.Fprintf(os.Stderr, "hoopa-ring: encode metadata: %v\n", err)
				os.Exit(1)
			}
			return
		}
		fmt.Printf("hoopa-ring %s (protocol %d, tailscale %s, %s, %s)\n",
			meta.Version, meta.ProtocolVersion, meta.Upstream, meta.Platform, meta.Go)
		return
	}

	if *fd != 3 || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "hoopa-ring: invalid bootstrap arguments")
		os.Exit(2)
	}
	if *dir == "" {
		*dir, _ = os.Getwd()
	}
	// Do not let tsnet select credentials or a control URL from ambient inputs.
	os.Clearenv()
	if *lab {
		os.Setenv("TS_ASSUME_NETWORK_UP_FOR_TEST", "1")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	node := &backend.Server{LabMode: *lab}
	rt := newPluginRuntime(ctx, runtimeConfig{
		Backend:    node,
		Node:       node.OutboundNode,
		RelayGuard: relayGuardFunc(runtime.GOOS, *lab, *labRelayGuard, *daemonSleepGuard),
	})
	defer rt.Close()
	if err := ipc.Run(ctx, *dir, Version, rt.Backend(), rt.Hooks()); err != nil {
		fmt.Fprintln(os.Stderr, "hoopa-ring: bootstrap or shutdown failed")
		os.Exit(2)
	}
}
