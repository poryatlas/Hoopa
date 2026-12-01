package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

const Version = "0.1.0-dev"

type Invocation struct {
	Paths  store.Paths
	JSON   bool
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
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
	WaitProcessExit   WaitProcessExitFunc
	OpenCoreLiveness  func(*store.Root) route.LocalCoreLiveness
	Exec              func(argv, env []string) error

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
	if globals.help || (len(rest) > 0 && rest[0] == "help") {
		if len(rest) > 0 && rest[0] == "help" {
			rest = rest[1:]
		}
		if len(rest) > 0 && rest[0] != "version" && a.command(rest[0]) == nil {
			return a.report(globals.json, a.usageError("unexpected argument to help"))
		}
		return a.report(globals.json, a.printUsage(globals.json, rest))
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
	paths, err := store.ResolvePaths(globals.home)
	if err != nil {
		return a.report(globals.json, err)
	}
	return a.report(globals.json, command(Invocation{
		Paths: paths, JSON: globals.json, Stdin: a.Stdin, Stdout: a.Stdout, Stderr: a.Stderr,
	}, rest[1:]))
}

func (a App) command(name string) Command {
	if command := a.Commands[name]; command != nil {
		return command
	}
	switch name {
	case "route":
		return routeCommand
	case "sub":
		return a.subCommand
	case "policy":
		return a.policyCommand
	case "env":
		return a.envCommand
	case "run":
		return a.runCommand
	case "daemon":
		return a.daemonCommand
	case "status":
		return a.statusCommand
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
	const compilerVersion = "hoopa-compiler/v1"
	if asJSON {
		return WriteSuccess(a.Stdout, map[string]string{
			"version": Version, "compiler_version": compilerVersion, "schema_version": store.SchemaVersion,
		})
	}
	_, err := fmt.Fprintf(a.Stdout, "hoopa %s (compiler %s, schema %s)\n", Version, compilerVersion, store.SchemaVersion)
	return err
}

func (a App) printUsage(asJSON bool, command []string) error {
	usage := a.usage()
	if synopsis := helpSynopsis(command); synopsis != "" {
		usage = "Usage: " + synopsis
	}
	if asJSON {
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
	case "route":
		switch op {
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
		case "on":
			return "hoopa env on [route]"
		case "switch":
			return "hoopa env switch <route>"
		case "off":
			return "hoopa env off"
		case "status":
			return "hoopa env status [--json]"
		}
		return envUsage
	case "run":
		return runUsage
	case "daemon":
		if op == "run" {
			return daemonRunUsage
		}
		return daemonUsage
	case "status":
		return statusUsage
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
	case "conns":
		return connsSynopsis(op)
	case "pick":
		return pickUsage
	case "watch":
		return watchUsage
	}
	return ""
}

func (a App) usage() string {
	commands := []string{"help", "version", "route", "sub", "policy", "env", "run", "daemon", "status", "apply", "rollback", "select",
		"groups", "nodes", "delay", "conns", "pick", "watch", "core"}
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

func (a App) report(asJSON bool, err error) int {
	if err == nil {
		return ExitOK
	}
	if errors.Is(err, errStreamInterrupted) {
		return ExitInterrupted
	}
	info := describeError(err)
	if asJSON {
		if writeErr := WriteError(a.Stdout, err); writeErr != nil {
			fmt.Fprintln(a.Stderr, store.Redact(writeErr.Error()))
			return ExitRuntime
		}
	} else {
		fmt.Fprintln(a.Stderr, store.Redact(info.Message))
		if usage, ok := info.Details["usage"].(string); ok {
			fmt.Fprintln(a.Stderr, usage)
		}
	}
	return info.ExitCode
}
