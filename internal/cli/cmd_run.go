package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/poryatlas/hoopa/internal/envfmt"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
)

const (
	basicRunUsage = "hoopa run <route> -- <command> [args...]"
	runUsage      = "hoopa run <route> [--target <profile>] -- <command> [args...]"
)

func (a App) runCommand(inv Invocation, args []string) error {
	boundary := slices.Index(args, "--")
	if boundary < 1 || strings.HasPrefix(args[0], "-") || boundary+1 >= len(args) || args[boundary+1] == "" {
		// This usage error is part of the original v1 JSON contract.
		return commandUsage("run requires a route and a command after --", basicRunUsage)
	}
	var target string
	switch {
	case boundary == 1:
		target = "generic"
	case boundary == 2 && strings.HasPrefix(args[1], "--target="):
		target = strings.TrimPrefix(args[1], "--target=")
	case boundary == 3 && args[1] == "--target":
		target = args[2]
	default:
		return commandUsage("Invalid run arguments", runUsage)
	}
	if store.ValidateProfileName(target) != nil || envfmt.IsStaticOnlyTarget(target) {
		return commandUsage("Unknown launch profile", runUsage)
	}
	argv := args[boundary+1:]
	var profile envfmt.Profile
	resolved, _, err := a.resolveRouteWithCheck(inv.Paths, &args[0], false, func(cfg store.Config) error {
		var ok bool
		profile, ok = envfmt.ResolveProfile(target, cfg.Env.Profiles)
		if !ok {
			return commandUsage("Unknown launch profile", runUsage)
		}
		return nil
	})
	if err != nil {
		return err
	}
	run := a.Exec
	if run == nil {
		run = platform.Exec
	}
	if advisory := envfmt.ReuseAdvisory(profile); advisory != "" {
		fmt.Fprintln(inv.Stderr, advisory)
	}
	err = run(argv, envfmt.ProfileEnvironment(os.Environ(), resolved, profile))
	if err == nil {
		return nil // Tests can inject an exec implementation that returns.
	}
	code, kind := ExitNotExecutable, "not_executable"
	if errors.Is(err, fs.ErrNotExist) {
		code, kind = ExitNotFound, "command_not_found"
	}
	return &store.ErrorInfo{
		Code: kind, ExitCode: code, Message: fmt.Sprintf("run %q: %v", argv[0], err),
	}
}
