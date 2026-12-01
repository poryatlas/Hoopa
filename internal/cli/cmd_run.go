package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/poryatlas/hoopa/internal/envfmt"
	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
)

const runUsage = "hoopa run <route> -- <command> [args...]"

func (a App) runCommand(inv Invocation, args []string) error {
	if len(args) < 3 || strings.HasPrefix(args[0], "-") || args[1] != "--" || args[2] == "" {
		return commandUsage("run requires a route and a command after --", runUsage)
	}
	resolved, err := a.resolveRoute(inv.Paths, &args[0], false)
	if err != nil {
		return err
	}
	run := a.Exec
	if run == nil {
		run = platform.Exec
	}
	err = run(args[2:], envfmt.ChildEnvironment(os.Environ(), resolved))
	if err == nil {
		return nil // Tests can inject an exec implementation that returns.
	}
	code, kind := ExitNotExecutable, "not_executable"
	if errors.Is(err, fs.ErrNotExist) {
		code, kind = ExitNotFound, "command_not_found"
	}
	return &store.ErrorInfo{
		Code: kind, ExitCode: code, Message: fmt.Sprintf("run %q: %v", args[2], err),
	}
}
