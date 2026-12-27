package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/poryatlas/hoopa/internal/envfmt"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

const (
	envUsage        = "hoopa env <init|resolve|show|on|switch|off|status> [args...]"
	envInitUsage    = "hoopa env init <bash|zsh|fish|pwsh>"
	envResolveUsage = "hoopa env resolve [route]"
	envShowUsage    = "hoopa env show <route> --target <target> [--launch | --docker-host <host>]"
)

func (a App) envCommand(inv Invocation, args []string) error {
	if len(args) == 0 {
		return commandUsage("an env operation is required", envUsage)
	}
	switch args[0] {
	case "init":
		if len(args) != 2 {
			return commandUsage("a shell is required", envInitUsage)
		}
		pinned, err := pinnedInvocation(inv.Paths)
		if err != nil {
			return err
		}
		script, ok := envfmt.Init(args[1], pinned)
		if !ok {
			return commandUsage("unsupported shell", envInitUsage)
		}
		return writeEnvText(inv, "script", script)
	case "on", "switch", "off", "status":
		pinned, err := pinnedInvocation(inv.Paths)
		if err != nil {
			return err
		}
		var setup []string
		for _, shell := range []string{"bash", "zsh", "fish", "pwsh"} {
			setup = append(setup, shell+": "+envfmt.SetupCommand(shell, pinned))
		}
		return &store.ErrorInfo{
			Code: "invalid_request", ExitCode: ExitUsage, Message: "Load the shell integration before running hoopa env " + args[0],
			Details: map[string]any{"usage": strings.Join(setup, "\n")},
		}
	case "resolve":
		// Keep session arguments behind the literal separator so an accidental
		// --home or --json cannot override the pinned shell invocation.
		if inv.JSON && len(args) >= 3 && args[1] == "--session" && args[2] == "--" {
			return a.resolveSession(inv, args[3:])
		}
		if len(args) > 2 || (len(args) == 2 && strings.HasPrefix(args[1], "-")) {
			return commandUsage("env resolve accepts at most one route", envResolveUsage)
		}
		var name *string
		if len(args) == 2 {
			name = &args[1]
		}
		resolved, err := a.resolveRoute(inv.Paths, name, true)
		if err != nil {
			return err
		}
		if inv.JSON {
			// The shell wire format carries the exact validated proxy settings.
			return writeJSON(inv.Stdout, envelope{SchemaVersion: store.SchemaVersion, OK: true, Data: resolved})
		}
		_, err = fmt.Fprintln(inv.Stdout, resolved.ProxyURL)
		return err
	case "show":
		return a.envShow(inv, args[1:])
	default:
		return commandUsage("unknown env operation", envUsage)
	}
}

func (a App) resolveSession(inv Invocation, args []string) error {
	const usage = "hoopa-env <on|switch> [route] [--target <profile>]"
	var name *string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = &args[0], args[1:]
	}
	target := "generic"
	switch {
	case len(args) == 0:
	case len(args) == 2 && args[0] == "--target":
		target = args[1]
	case len(args) == 1 && strings.HasPrefix(args[0], "--target="):
		target = strings.TrimPrefix(args[0], "--target=")
	default:
		return commandUsage("Invalid session arguments", usage)
	}
	if store.ValidateProfileName(target) != nil || envfmt.IsStaticOnlyTarget(target) {
		return commandUsage("Unknown session profile", usage)
	}
	var profile envfmt.Profile
	resolved, _, err := a.resolveRouteWithCheck(inv.Paths, name, true, func(cfg store.Config) error {
		var ok bool
		profile, ok = envfmt.ResolveProfile(target, cfg.Env.Profiles)
		if !ok {
			return commandUsage("Unknown session profile", usage)
		}
		if !profile.SessionSafe() {
			return commandUsage("Profile contains a reserved shell variable", usage)
		}
		return nil
	})
	// A configuration diagnostic can contain an unrecognized placeholder
	// from extra_env. Keep the resolver's failure envelope free of values.
	if errors.Is(err, store.ErrValidation) {
		return fmt.Errorf("%w: invalid route or session configuration", store.ErrValidation)
	}
	if err != nil {
		return err
	}
	if advisory := envfmt.ReuseAdvisory(profile); advisory != "" {
		fmt.Fprintln(inv.Stderr, advisory)
	}
	// Only the explicit session request carries the selected profile values.
	data := struct {
		route.ResolvedRoute
		Environment []string `json:"environment"`
	}{resolved, envfmt.ProfileEnvironment(nil, resolved, profile)}
	return writeJSON(inv.Stdout, envelope{SchemaVersion: store.SchemaVersion, OK: true, Data: data})
}

func (a App) envShow(inv Invocation, args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return commandUsage("a route is required", envShowUsage)
	}
	flags := commandFlags("env show")
	launch := flags.Bool("launch", false, "export a reusable launch command")
	var target string
	flags.Func("target", "snippet target", func(value string) error {
		if target != "" || value == "" {
			return errors.New("expected one nonempty target")
		}
		target = value
		return nil
	})
	var host *string
	flags.Func("docker-host", "container-reachable proxy host", func(value string) error {
		host = &value
		return nil
	})
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return commandUsage("invalid env show flags or arguments", envShowUsage)
	}
	if target == "" || store.ValidateProfileName(target) != nil {
		return commandUsage("--target must be bash, zsh, fish, pwsh, docker, dotenv, ide, exec, generic, node, or a configured env.profiles name", envShowUsage)
	}
	if *launch && envfmt.IsStaticOnlyTarget(target) {
		return commandUsage("--launch requires generic, node, or a configured env.profiles profile", envShowUsage)
	}
	if host != nil && target != "docker" {
		return commandUsage("--docker-host requires --target docker", envShowUsage)
	}

	resolved, cfg, err := a.resolveRouteWithCheck(inv.Paths, &args[0], true, func(cfg store.Config) error {
		if *launch {
			if _, ok := envfmt.ResolveProfile(target, cfg.Env.Profiles); !ok {
				return commandUsage("--launch requires generic, node, or a configured env.profiles profile", envShowUsage)
			}
			return nil
		}
		if !envfmt.ValidTarget(target, cfg.Env.Profiles) {
			return commandUsage("--target must be bash, zsh, fish, pwsh, docker, dotenv, ide, exec, generic, node, or a configured env.profiles name", envShowUsage)
		}
		return nil
	})
	if err != nil {
		return err
	}
	var pinned envfmt.Invocation
	if *launch || target == "exec" {
		pinned, err = pinnedInvocation(inv.Paths)
		if err != nil {
			return err
		}
	}
	var snippet string
	if *launch {
		snippet, err = envfmt.LaunchSnippet(target, resolved.Route, pinned, cfg.Env.Profiles)
	} else {
		snippet, err = envfmt.Show(target, resolved, host, pinned, cfg.Env.Profiles)
	}
	if err != nil {
		return err
	}
	return writeEnvText(inv, "snippet", snippet)
}

func pinnedInvocation(paths store.Paths) (envfmt.Invocation, error) {
	binary, err := os.Executable()
	if err != nil {
		return envfmt.Invocation{}, err
	}
	binary, err = filepath.Abs(binary)
	if err != nil {
		return envfmt.Invocation{}, err
	}
	return envfmt.Invocation{Executable: binary, Home: paths.Root}, nil
}

func writeEnvText(inv Invocation, key, text string) error {
	if inv.JSON {
		return writeJSON(inv.Stdout, envelope{
			SchemaVersion: store.SchemaVersion, OK: true, Data: map[string]string{key: text},
		})
	}
	_, err := io.WriteString(inv.Stdout, text)
	return err
}

// Without a verifier, only external routes are eligible.
type unverifiedCore struct{}

func (unverifiedCore) OwnsListener(string, uint16) (bool, error) {
	return false, errors.New("managed core liveness is unavailable")
}

func (a App) routeResolver(ctx context.Context, disk route.DiskRuntime) route.Resolver {
	core := a.LocalCoreLiveness
	if core == nil && a.OpenCoreLiveness != nil {
		core = a.OpenCoreLiveness(disk.State)
	}
	if core == nil {
		core = unverifiedCore{}
	}
	if scoped, ok := core.(interface {
		WithContext(context.Context) route.LocalCoreLiveness
	}); ok {
		core = scoped.WithContext(ctx)
	}
	return route.Resolver{
		State: disk, Tx: disk, Core: core,
		Taint: route.DiskTaintReader{State: disk.State, Alive: a.TaintAlive},
	}
}

func (a App) resolveRoute(paths store.Paths, requested *string, listAvailable bool) (route.ResolvedRoute, error) {
	resolved, _, err := a.resolveRouteWithCheck(paths, requested, listAvailable, nil)
	return resolved, err
}

func (a App) resolveRouteWithCheck(paths store.Paths, requested *string, listAvailable bool, validate func(store.Config) error) (route.ResolvedRoute, store.Config, error) {
	lock, cfg, file, err := loadRouteView(paths, false)
	if err != nil {
		return route.ResolvedRoute{}, store.Config{}, err
	}
	defer lock.Close()
	if validate != nil {
		if err := validate(cfg); err != nil {
			return route.ResolvedRoute{}, store.Config{}, err
		}
	}
	disk, err := openDiskRuntime(paths)
	if err != nil {
		return route.ResolvedRoute{}, store.Config{}, err
	}
	if disk.State != nil {
		defer disk.State.Close()
	}
	resolver := a.routeResolver(context.Background(), disk)
	name := cfg.DefaultRoute
	if requested != nil {
		name = *requested
	}
	var resolved route.ResolvedRoute
	switch index := routeIndex(file.Routes, name); {
	case requested == nil && name == "":
		err = &store.ErrorInfo{
			Code: "default_route_unset", Message: "No default route is configured", ExitCode: ExitRouteUnavailable,
			Details: map[string]any{},
		}
	case index < 0:
		err = &route.UnavailableError{Route: name, Code: "route_not_found"}
	default:
		resolved, err = resolver.Resolve(file.Routes[index], cfg)
		if err == nil {
			if err := resolved.ValidateEnvironment(); err != nil {
				return route.ResolvedRoute{}, store.Config{}, err
			}
		}
	}
	if err != nil && listAvailable && ExitCode(err) == ExitRouteUnavailable {
		info := describeError(err)
		available := make([]string, 0)
		for _, declared := range file.Routes {
			if declared.Name == name {
				continue
			}
			if value, err := resolver.Resolve(declared, cfg); err == nil && value.ValidateEnvironment() == nil {
				available = append(available, value.Route)
			}
		}
		sort.Strings(available)
		info.Details["available_routes"] = available
		message := strings.Join(available, ", ")
		if message == "" {
			message = "(none)"
		}
		info.Message += ". Available routes: " + message
		err = &info
	}
	return resolved, cfg, err
}
