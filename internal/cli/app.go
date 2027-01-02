package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/poryatlas/hoopa/internal/buildinfo"
	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

const Version = buildinfo.Version

type Invocation struct {
	Paths  store.Paths
	JSON   bool
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer

	signalContext context.Context
	doctorHome    string
	requireReady  bool
	readyRoute    string
}

// Command receives the remaining arguments, including any literal -- boundary.
type Command func(Invocation, []string) error

type App struct {
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
	Commands map[string]Command

	LocalCoreLiveness route.LocalCoreLiveness
	TaintAlive        func(route.CoreIdentity) (bool, error)
	PeerVerify        PeerVerifyFunc
	// OpenDaemonPidfd and WaitProcessExit preserve legacy test injection.
	OpenDaemonPidfd  func(platform.ProcessIdentity) (int, error)
	WaitProcessExit  WaitProcessExitFunc
	OpenCoreLiveness func(*store.Root) route.LocalCoreLiveness
	Exec             func(argv, env []string) error

	validateDryRun core.ValidateExecFunc
}

type globalFlags struct {
	home    string
	json    bool
	version bool
	help    bool
}

func (a App) Run(args []string) int {
	globals, rest, err := parseGlobals(args)
	if err != nil {
		return a.report(globals.json, err)
	}
	if len(rest) > 0 && (rest[0] == "tailscale" || rest[0] == "gate") {
		return a.reportRetired(globals.json, retiredMigrationError("hoopa "+rest[0]))
	}
	if globals.help || (len(rest) > 0 && rest[0] == "help") {
		if len(rest) > 0 && rest[0] == "help" {
			rest = rest[1:]
		}
		if len(rest) > 0 && (rest[0] == "tailscale" || rest[0] == "gate") {
			return a.reportRetired(globals.json, retiredMigrationError("hoopa "+rest[0]))
		}
		if len(rest) > 0 && rest[0] != "version" && a.command(rest[0]) == nil {
			return a.report(globals.json, a.usageError("unexpected argument to help"))
		}
		return a.report(globals.json, a.printUsage(globals.json, rest))
	}
	if len(rest) > 1 && rest[0] == "version" && rest[1] == "--verbose" && !globals.version {
		rest = append([]string{"diagnostics"}, rest[2:]...)
	}
	if globals.version || (len(rest) > 0 && rest[0] == "version") {
		if len(rest) > 1 || (len(rest) == 1 && rest[0] != "version") {
			return a.report(globals.json, a.usageError("unexpected argument to version"))
		}
		return a.report(globals.json, a.printVersion(globals.json))
	}
	if len(rest) == 0 {
		return a.report(globals.json, a.usageError("a command is required"))
	}
	command := a.command(rest[0])
	if command == nil {
		return a.report(globals.json, a.usageError("unknown command or flag"))
	}
	inv := Invocation{JSON: globals.json, Stdin: a.Stdin, Stdout: a.Stdout, Stderr: a.Stderr}
	if rest[0] == "doctor" && a.Commands["doctor"] == nil {
		// Reject malformed actions before opening the workspace and include
		// home validation in the command deadline.
		inv.doctorHome = globals.home
	} else {
		inv.Paths, err = store.ResolvePaths(globals.home)
		if err != nil {
			if rest[0] == "ring" && globals.json {
				return a.reportRing(err)
			}
			if rest[0] == "diagnostics" {
				err = fmt.Errorf("%w: cannot resolve workspace", store.ErrValidation)
			}
			return a.report(globals.json, err)
		}
	}
	switch rest[0] {
	case "ring", "diagnostics", "setup", "deps", "telemetry", "usage", "quota", "health", "events", "notify", "doctor":
		ctx, stop := WithSignalContext(context.Background())
		defer stop()
		inv.signalContext = ctx
		err := command(inv, rest[1:])
		// Some commands return ctx.Err() from their own request context.
		// Finish processing any delivered signal before reporting that error.
		stop()
		var interrupted *SignalError
		if errors.Is(err, context.Canceled) && errors.As(context.Cause(ctx), &interrupted) {
			err = interrupted
		}
		if errors.Is(err, errStreamInterrupted) {
			return ExitInterrupted
		}
		if rest[0] == "ring" && globals.json && err != nil {
			return a.reportRing(err)
		}
		return a.report(globals.json, err)
	default:
		err := command(inv, rest[1:])
		return a.report(globals.json, err)
	}
}

// WithSignalContext cancels with the first SIGINT or SIGTERM received. Stop
// unregisters the signal handler and preserves a signal already delivered.
func WithSignalContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(parent)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if sig, ok := <-signals; ok {
			cancel(&SignalError{Signal: sig})
		}
	}()
	return ctx, sync.OnceFunc(func() {
		signal.Stop(signals)
		close(signals)
		<-done
		cancel(nil)
	})
}

func (inv Invocation) v2CommandContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	if inv.signalContext == nil {
		return commandContext(timeout)
	}
	return context.WithTimeout(inv.signalContext, timeout)
}

func (a App) command(name string) Command {
	if command := a.Commands[name]; command != nil {
		return command
	}
	switch name {
	case "diagnostics":
		return a.diagnosticsCommand
	case "setup":
		return setupCommand
	case "deps":
		return a.depsCommand
	case "telemetry":
		return a.telemetryCommand
	case "config":
		return configCommand
	case "completion":
		return completionCommand
	case "route":
		return routeCommand
	case "pool":
		return poolCommand
	case "tailscale":
		return tailscaleCommand
	case "ring":
		return a.ringCommand
	case "gate":
		return a.gateCommand
	case "sub":
		return a.subCommand
	case "policy":
		return a.policyCommand
	case "env":
		return a.envCommand
	case "doctor":
		return a.doctorCommand
	case "run":
		return a.runCommand
	case "daemon":
		return a.daemonCommand
	case "service":
		return a.serviceCommand
	case "status":
		return a.statusCommand
	case "usage":
		return a.usageCommand
	case "quota":
		return a.quotaCommand
	case "health":
		return a.healthCommand
	case "events":
		return a.eventsCommand
	case "notify":
		return a.notifyCommand
	case "breaker":
		return a.breakerCommand
	case "apply":
		return a.applyCommand
	case "rollback":
		return a.rollbackCommand
	case "core":
		return a.coreCommand
	case "select":
		return a.selectCommand
	case "groups":
		return a.groupsCommand
	case "nodes":
		return a.nodesCommand
	case "delay":
		return a.delayCommand
	case "best":
		return a.bestCommand
	case "conns":
		return a.connsCommand
	case "pick":
		return a.pickCommand
	case "watch":
		return a.watchCommand
	default:
		return nil
	}
}

func parseGlobals(args []string) (globalFlags, []string, error) {
	var opts globalFlags
	parser := flag.NewFlagSet("hoopa", flag.ContinueOnError)
	parser.SetOutput(io.Discard)
	parser.StringVar(&opts.home, "home", "", "redirect Hoopa directories")
	parser.BoolVar(&opts.version, "version", false, "print version metadata")
	parser.BoolVar(&opts.help, "help", false, "print usage")
	parser.BoolVar(&opts.help, "h", false, "print usage")

	var flags, rest []string
	missingHome := false
	invalidJSON := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		name, value, hasValue := strings.Cut(arg, "=")
		switch name {
		case "--home":
			if !hasValue {
				if i+1 == len(args) || strings.HasPrefix(args[i+1], "-") {
					missingHome = true
					continue
				}
				i++
				value = args[i]
			}
			missingHome = missingHome || value == ""
			flags = append(flags, "--home="+value)
		case "--json":
			// Keep the output mode even if an earlier flag is malformed.
			if !hasValue {
				opts.json = true
			} else if enabled, err := strconv.ParseBool(value); err != nil {
				invalidJSON = true
			} else {
				opts.json = enabled
			}
		case "--version", "--help", "-h":
			flags = append(flags, arg)
		default:
			rest = append(rest, arg)
		}
	}
	if err := parser.Parse(flags); err != nil || invalidJSON {
		return opts, nil, &store.ErrorInfo{Code: "invalid_request", Message: "invalid global flag value", ExitCode: ExitUsage}
	}
	if missingHome {
		return opts, nil, &store.ErrorInfo{Code: "invalid_request", Message: "--home requires a directory", ExitCode: ExitUsage}
	}
	return opts, rest, nil
}

func (a App) printVersion(asJSON bool) error {
	if asJSON {
		return WriteSuccess(a.Stdout, map[string]string{
			"version": Version, "compiler_version": store.CompilerVersionV1, "schema_version": store.SchemaVersion,
		})
	}
	_, err := fmt.Fprintf(a.Stdout, "hoopa %s (compiler %s, schema %s)\n", Version, store.CompilerVersionV1, store.SchemaVersion)
	return err
}

func (a App) printUsage(asJSON bool, command []string) error {
	usage := a.usage()
	if synopsis := helpSynopsis(command); synopsis != "" {
		usage = "Usage: " + synopsis + commandDetails(command)
	}
	if asJSON {
		if len(command) > 0 && command[0] == "ring" {
			return writeJSON(a.Stdout, envelope{SchemaVersion: "v2", OK: true, Data: map[string]string{"usage": usage}})
		}
		return WriteSuccess(a.Stdout, map[string]string{"usage": usage})
	}
	_, err := fmt.Fprintln(a.Stdout, usage)
	return err
}

func helpSynopsis(command []string) string {
	if len(command) == 0 {
		return ""
	}
	op := ""
	if len(command) > 1 {
		op = command[1]
	}
	switch command[0] {
	case "diagnostics":
		return diagnosticsUsage
	case "version":
		return "hoopa version [--verbose [--offline]]"
	case "setup":
		return setupUsage
	case "deps":
		return depsSynopsis(op)
	case "telemetry":
		return telemetryUsage
	case "config":
		if op == "set" {
			return configSetUsage
		}
		if op == "init" || op == "show" {
			return "hoopa config " + op + " [--json]"
		}
		return configUsage
	case "completion":
		return completionUsage
	case "route":
		switch op {
		case "set":
			return routeSetUsage
		case "add":
			return routeAddUsage
		case "update":
			return "hoopa route update <name> [flags]"
		case "remove", "show":
			return "hoopa route " + op + " <name>"
		case "list":
			return "hoopa route list"
		case "default":
			return routeDefaultUsage
		}
		return routeUsage
	case "pool":
		return poolSynopsis(op)
	case "ring":
		return ringSynopsis(op)
	case "sub":
		return subSynopsis(op)
	case "policy":
		operation := ""
		if len(command) > 2 {
			operation = command[2]
		}
		return policySynopsis(op, operation)
	case "env":
		switch op {
		case "init":
			return envInitUsage
		case "resolve":
			return envResolveUsage
		case "show":
			return envShowUsage
		case "on", "switch":
			return "hoopa env " + op + " [route] [--target <profile>]"
		case "off":
			return "hoopa env off"
		case "status":
			return "hoopa env status [--json]"
		}
		return envUsage
	case "doctor":
		return doctorUsage
	case "run":
		return runUsage
	case "daemon":
		if op == "run" {
			return daemonRunUsage
		}
		if op == "stop" {
			return daemonStopUsage
		}
		return daemonUsage
	case "service":
		return serviceUsage
	case "status":
		return statusUsage
	case "usage":
		return usageSynopsis
	case "quota":
		return quotaSynopsis
	case "health":
		if op == "check" {
			return healthCheckSynopsis
		}
		if op == "status" {
			return healthStatusSynopsis
		}
		return healthStatusSynopsis + "\n       " + healthCheckSynopsis
	case "events":
		switch op {
		case "show":
			return eventsShowSynopsis
		case "list":
			return eventsListSynopsis
		}
		return eventsListSynopsis + "\n       " + eventsShowSynopsis
	case "notify":
		switch op {
		case "replay":
			return "hoopa notify replay [--dry-run | --apply]"
		case "test":
			return notifyTestSynopsis
		case "channels":
			return notifyChannelsSynopsis
		}
		return notifyChannelsSynopsis + "\n       " + notifyTestSynopsis
	case "breaker":
		return breakerSynopsis(op)
	case "apply":
		return applyUsage
	case "rollback":
		return rollbackUsage
	case "core":
		sub := ""
		if len(command) > 2 {
			sub = command[2]
		}
		return coreSynopsis(op, sub)
	case "select":
		return selectUsage
	case "groups":
		return groupsUsage
	case "nodes":
		return nodesUsage
	case "delay":
		return delayUsage
	case "best":
		return bestUsage
	case "conns":
		return connsSynopsis(op)
	case "pick":
		return pickUsage
	case "watch":
		return watchUsage
	}
	return ""
}

func builtinCommands() []string {
	return []string{"help", "version", "diagnostics", "setup", "deps", "telemetry", "completion", "config", "route", "pool", "ring", "sub", "policy", "env", "run", "daemon", "service", "status", "apply", "rollback", "select",
		"groups", "nodes", "delay", "best", "conns", "pick", "watch", "core", "usage", "quota", "health", "events", "notify", "breaker", "doctor"}
}

func (a App) usage() string {
	commands := builtinCommands()
	for name := range a.Commands {
		if !slices.Contains(commands, name) {
			commands = append(commands, name)
		}
	}
	sort.Strings(commands)
	return "Usage: hoopa [--home <dir>] [--json] <command> [args...]\nCommands: " +
		strings.Join(commands, ", ") + "\nGlobal flags: --home <dir>, --json, --version, -h, --help"
}

func (a App) usageError(message string) error {
	return &store.ErrorInfo{
		Code: "invalid_request", Message: message, ExitCode: ExitUsage,
		Details: map[string]any{"usage": a.usage()},
	}
}

func (a App) report(asJSON bool, err error, sensitive ...string) int {
	if err == nil {
		return ExitOK
	}
	if errors.Is(err, errStreamInterrupted) {
		return ExitInterrupted
	}
	var checkExit healthCheckExit
	if errors.As(err, &checkExit) {
		return int(checkExit)
	}
	info := describeError(err)
	if asJSON {
		if writeErr := WriteError(a.Stdout, err, sensitive...); writeErr != nil {
			fmt.Fprintln(a.Stderr, store.Redact(writeErr.Error()))
			return ExitRuntime
		}
	} else {
		fmt.Fprintln(a.Stderr, store.Redact(info.Message, sensitive...))
		if nextStep, ok := info.Details["next_step"].(string); ok && strings.TrimSpace(nextStep) != "" {
			fmt.Fprintln(a.Stderr, "Next step:", store.Redact(nextStep, sensitive...))
		}
		if usage, ok := info.Details["usage"].(string); ok {
			fmt.Fprintln(a.Stderr, usage)
		}
	}
	return info.ExitCode
}

func (a App) reportRetired(asJSON bool, err error) int {
	if asJSON {
		return a.reportRing(err)
	}
	info := describeError(err)
	fmt.Fprintln(a.Stderr, store.Redact(info.Message))
	if hint, ok := info.Details["hint"].(string); ok && hint != "" {
		fmt.Fprintln(a.Stderr, "Hint:", hint)
	}
	return info.ExitCode
}
