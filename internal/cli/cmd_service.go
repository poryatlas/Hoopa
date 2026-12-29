package cli

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/poryatlas/hoopa/internal/store"
)

const (
	serviceUsage              = "hoopa service render systemd [--listen <addr>] | service <install|enable|disable|start|stop|restart|status|uninstall> [--dry-run]"
	serviceRenderSystemdUsage = "hoopa service render systemd [--listen <addr>] [--json]"
)

func (a App) serviceCommand(inv Invocation, args []string) error {
	if len(args) > 0 && args[0] != "render" {
		return manageService(inv, args)
	}
	if len(args) < 2 || args[0] != "render" || args[1] != "systemd" {
		return commandUsage("Expected service render systemd", serviceUsage)
	}
	flags := commandFlags("service render systemd")
	listen := flags.String("listen", "", "optional loopback listen address")
	if err := flags.Parse(args[2:]); err != nil || flags.NArg() != 0 {
		return commandUsage("Invalid service render systemd arguments", serviceRenderSystemdUsage)
	}
	hasListen := false
	flags.Visit(func(f *flag.Flag) { hasListen = hasListen || f.Name == "listen" })
	if hasListen {
		if _, err := store.ParseLoopbackAddrPort(*listen); err != nil {
			return err
		}
	}

	unit, execStart, err := renderUserUnit(inv.Paths, *listen)
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, map[string]any{
			"manager":          "systemd-user",
			"unit_name":        "hoopa.service",
			"recommended_path": "~/.config/systemd/user/hoopa.service",
			"exec_start":       execStart,
			"unit":             unit,
		})
	}
	_, err = fmt.Fprint(inv.Stdout, unit)
	return err
}

func renderUserUnit(paths store.Paths, listen string) (string, string, error) {
	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return "", "", fmt.Errorf("cannot pin the Hoopa executable")
	}
	if strings.ContainsAny(exePath, "\r\n\x00") || strings.ContainsAny(paths.Root, "\r\n\x00") || strings.ContainsAny(listen, "\r\n\x00") {
		return "", "", &store.ErrorInfo{Code: "validation_failed", Message: "Rendered systemd arguments cannot contain control characters", ExitCode: ExitValidation}
	}

	execParts := []string{systemdQuoteArg(exePath)}
	if paths.Root != "" {
		execParts = append(execParts, "--home", systemdQuoteArg(paths.Root))
	}
	execParts = append(execParts, "daemon", "run")
	if listen != "" {
		execParts = append(execParts, "--listen", systemdQuoteArg(listen))
	}
	execStart := strings.Join(execParts, " ")

	environment := []string{"Environment=PATH=%h/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	if paths.Root == "" {
		// The SSH shell and user manager need to agree on the same XDG store.
		// Do not copy credentials, a session PATH, or a stale HOOPA_HOME.
		environment = append(environment, "UnsetEnvironment=HOOPA_HOME")
		for _, key := range []string{"XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"} {
			value := os.Getenv(key)
			if !filepath.IsAbs(value) {
				value = ""
			}
			if strings.ContainsAny(value, "\r\n\x00") {
				return "", "", fmt.Errorf("%w: invalid XDG directory", store.ErrValidation)
			}
			// Environment= expands specifiers but does not expand dollar signs.
			quoted := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%").Replace(value)
			environment = append(environment, `Environment="`+key+"="+quoted+`"`)
		}
	}
	unit := strings.Join([]string{
		"[Unit]",
		"Description=Hoopa proxy control-plane daemon",
		"After=network-online.target",
		"Wants=network-online.target",
		"",
		"[Service]",
		"Type=simple",
		strings.Join(environment, "\n"),
		"TimeoutStopSec=90s",
		"ExecStart=" + execStart,
		"Restart=on-failure",
		"RestartSec=3",
		"KillMode=process",
		"NoNewPrivileges=true",
		"UMask=0077",
		"",
		"[Install]",
		"WantedBy=default.target",
		"",
	}, "\n")

	return unit, execStart, nil
}
func systemdQuoteArg(arg string) string {
	if arg == "" {
		return `""`
	}
	needsQuote := false
	for _, r := range arg {
		if r <= ' ' || r == '"' || r == '\'' || r == '\\' || r == '%' || r == '$' {
			needsQuote = true
			break
		}
	}
	if !needsQuote {
		return arg
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range arg {
		switch r {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '%':
			b.WriteString("%%")
		case '$':
			b.WriteString("$$")
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
