package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/deps"
	"github.com/poryatlas/hoopa/internal/envfmt"
	"github.com/poryatlas/hoopa/internal/ring"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const setupUsage = "hoopa setup [--interactive] [--scenario auto|external|managed] [--install-deps] [--shell bash|zsh|fish] [--service] [--dry-run]"

type setupOptions struct {
	Scenario string `json:"scenario"`
	Shell    string `json:"shell,omitempty"`
	Install  bool   `json:"install_deps"`
	Service  bool   `json:"service"`
	DryRun   bool   `json:"dry_run"`
}

func promptSetup(inv Invocation, opts *setupOptions) error {
	if inv.Stdin == nil || inv.JSON {
		return commandUsage("Interactive setup requires text input and output", setupUsage)
	}
	ctx := inv.signalContext
	if ctx == nil {
		ctx = context.Background()
	}
	scan := bufio.NewScanner(inv.Stdin)
	scanned := make(chan bool, 1)
	for _, question := range []struct {
		prompt string
		dest   *string
		choice *bool
	}{
		{"Scenario (auto/external/managed)", &opts.Scenario, nil},
		{"Install required official packages and select them (yes/no)", nil, &opts.Install},
		{"Shell integration (bash/zsh/fish, empty to skip)", &opts.Shell, nil},
		{"Install the systemd user unit without starting it (yes/no)", nil, &opts.Service},
	} {
		fmt.Fprint(inv.Stderr, question.prompt, " > ")
		go func() { scanned <- scan.Scan() }()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ok := <-scanned:
			if !ok {
				return errors.New("Setup cancelled before any changes")
			}
		}
		v := strings.TrimSpace(scan.Text())
		if question.dest != nil {
			if v != "" {
				*question.dest = v
			}
			continue
		}
		if v != "" && v != "yes" && v != "no" {
			return commandUsage("Answer yes or no", setupUsage)
		}
		*question.choice = v == "yes"
	}
	return ctx.Err()
}

func setupCommand(inv Invocation, args []string) error {
	var opts setupOptions
	flags := commandFlags("setup")
	interactive := flags.Bool("interactive", false, "prompt for choices")
	flags.StringVar(&opts.Scenario, "scenario", "auto", "dependency scenario")
	flags.StringVar(&opts.Shell, "shell", "", "opt into shell integration")
	flags.BoolVar(&opts.Service, "service", false, "install a systemd user unit")
	flags.BoolVar(&opts.Install, "install-deps", false, "install official packages")
	flags.BoolVar(&opts.DryRun, "dry-run", false, "preview without writes or downloads")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return commandUsage("Invalid setup options", setupUsage)
	}
	if *interactive {
		if err := promptSetup(inv, &opts); err != nil {
			return err
		}
	}
	if !deps.ValidScenario(opts.Scenario) {
		return commandUsage("Unknown scenario", setupUsage)
	}
	ctx, cancel := inv.v2CommandContext(4 * time.Minute)
	defer cancel()
	report, err := deps.Check(ctx, inv.Paths, opts.Scenario)
	if err != nil {
		return err
	}
	if opts.Shell != "" {
		if err := setupShell(inv.Paths, opts.Shell, true); err != nil {
			return err
		}
	}
	if opts.Service {
		if _, err := userService(inv.Paths, "install", true); err != nil {
			return err
		}
	}
	var packages []deps.Result
	if opts.Install {
		for _, b := range report.Binaries {
			if !b.Required {
				continue
			}
			result, err := deps.Manage(ctx, inv.Paths, deps.Request{Action: "install", Tool: b.Name, DryRun: opts.DryRun})
			if err != nil {
				return err
			}
			packages = append(packages, result)
		}
		if !opts.DryRun {
			report, err = deps.Check(ctx, inv.Paths, opts.Scenario)
			if err != nil {
				return err
			}
		}
	}
	created := false
	ringStateInitialized := false
	if !opts.DryRun {
		err := inv.Paths.InitConfig()
		if err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		created = err == nil
		ringStateInitialized, err = initFreshRingState(ctx, inv.Paths)
		if err != nil {
			return err
		}
		if opts.Shell != "" {
			if err := setupShell(inv.Paths, opts.Shell, false); err != nil {
				return err
			}
		}
	}
	var unit *serviceReport
	if opts.Service {
		r, err := userService(inv.Paths, "install", opts.DryRun)
		if err != nil {
			return err
		}
		unit = &r
	}
	next := map[string]string{
		"auto":     "Review hoopa config show and hoopa deps check before declaring routes.",
		"external": "Add an external route with hoopa route add NAME --type external --url URL.",
		"managed":  "Declare a route, then review hoopa apply --dry-run before publishing.",
	}[opts.Scenario]
	if inv.JSON {
		return WriteSuccess(inv.Stdout, map[string]any{
			"options":                opts,
			"config_created":         created,
			"ring_state_initialized": ringStateInitialized,
			"dependencies":           report,
			"packages":               packages,
			"unit":                   unit,
			"next":                   next,
		})
	}
	fmt.Fprintf(inv.Stdout, "Setup dry_run=%t config_created=%t (preserve existing config) scenario=%s dependencies_ready=%t shell=%q\n", opts.DryRun, created, opts.Scenario, report.Ready, opts.Shell)
	for _, p := range packages {
		fmt.Fprintf(inv.Stdout, "Official %s %s sha256=%s\n", p.Tool, p.Release, p.SHA256)
	}
	for _, b := range report.Binaries {
		if b.Required {
			fmt.Fprintf(inv.Stdout, "  %s %s (%s)\n", b.Name, b.Status, b.Source)
		}
	}
	if unit != nil {
		fmt.Fprintf(inv.Stdout, "Install user unit, manager=%s. %s\n", unit.Manager, unit.Hint)
	}
	_, err = fmt.Fprintln(inv.Stdout, next)
	return err
}

// initFreshRingState initializes durable Ring safety state only for a
// confirmed clean workspace with no existing state/ring directory and no
// legacy v0.3 Tailscale/Gate traces, preserving both existing Ring state and
// the legacy migration interlock.
func initFreshRingState(ctx context.Context, paths store.Paths) (bool, error) {
	if _, err := os.Lstat(paths.RingStateDir()); err == nil {
		return false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	lock, err := paths.LockConfigContext(ctx, false)
	if err != nil {
		return false, err
	}
	defer lock.Close()
	if _, err := os.Lstat(paths.RingStateDir()); err == nil {
		return false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	for _, legacyPath := range []string{
		filepath.Join(paths.ConfigDir, store.TailscaleFile),
		filepath.Join(paths.StateDir, "tailscale"),
		filepath.Join(paths.StateDir, store.GateStateFile),
		filepath.Join(paths.StateDir, "gates"),
		filepath.Join(paths.StateDir, "gate-pending"),
		filepath.Join(paths.RuntimeDir, "tailscale-gate.sock"),
	} {
		if _, err := os.Lstat(legacyPath); err == nil || !errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
	}
	report, err := ring.ScanLegacyWorkspace(ctx, ring.ScanOptions{Paths: paths})
	if err != nil {
		return false, err
	}
	if !report.Ready || report.LegacyPresent == nil || *report.LegacyPresent || len(report.Blockers) != 0 {
		return false, nil
	}
	state, err := store.OpenRoot(paths.StateDir, true)
	if err != nil {
		return false, err
	}
	defer state.Close()
	ringStore, err := store.InitializeRingState(state)
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := ringStore.Close(); err != nil {
		return false, err
	}
	return true, nil
}

// Append one complete marked block under flock. Never rewrite, source, or
// change the mode of an existing startup file.
func setupShell(paths store.Paths, shell string, dry bool) error {
	dir, err := os.UserHomeDir()
	name := "." + shell + "rc"
	switch shell {
	case "bash", "zsh":
		if shell == "zsh" && os.Getenv("ZDOTDIR") != "" {
			dir = os.Getenv("ZDOTDIR")
		}
	case "fish":
		if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
			dir, err = xdg, nil
		} else {
			dir, err = os.UserConfigDir()
		}
		name = "fish/conf.d/hoopa.fish"
	default:
		return commandUsage("Unknown shell", setupUsage)
	}
	if err != nil || !filepath.IsAbs(dir) {
		return fmt.Errorf("%w: missing shell directory", store.ErrValidation)
	}
	path := filepath.Join(dir, name)
	pinned, err := pinnedInvocation(paths)
	if err != nil {
		return err
	}
	cmd := envfmt.SetupCommand(shell, pinned)
	if strings.ContainsAny(cmd, "\r\n") {
		return fmt.Errorf("%w: invalid shell arguments", store.ErrValidation)
	}
	const marker = "# >>> hoopa env >>>"
	block := marker + "\n" + cmd + "\n# <<< hoopa env <<<\n"
	check := func(data []byte) (bool, error) {
		if bytes.Count(data, []byte(marker)) == 1 && bytes.Contains(data, []byte(block)) {
			return false, nil
		}
		if len(data) > 1<<20 || bytes.Contains(data, []byte("hoopa env >>>")) || bytes.Contains(data, []byte("<<< hoopa env")) || bytes.Contains(data, []byte{0}) || shell == "fish" && len(data) != 0 {
			return false, fmt.Errorf("%w: inspect existing shell integration before setup", store.ErrValidation)
		}
		return true, nil
	}
	if dry {
		data, err := readUserFile(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		_, err = check(data)
		return err
	}
	f, err := openUserFile(path, unix.O_RDWR|unix.O_APPEND|unix.O_CREAT)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil {
		return err
	}
	if write, err := check(data); err != nil || !write {
		return err
	}
	if _, err := f.WriteString("\n" + block); err != nil {
		return err
	}
	return f.Sync()
}
