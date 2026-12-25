package cli

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/poryatlas/hoopa/internal/store"
)

const (
	serviceUsage              = "hoopa service render systemd [--listen <addr>] [--json]"
	serviceRenderSystemdUsage = "hoopa service render systemd [--listen <addr>] [--json]"
)

func (a App) serviceCommand(inv Invocation, args []string) error {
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

	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		exePath = "hoopa"
	}
	if strings.ContainsAny(exePath, "\r\n\x00") || strings.ContainsAny(inv.Paths.Root, "\r\n\x00") || strings.ContainsAny(*listen, "\r\n\x00") {
		return &store.ErrorInfo{Code: "validation_failed", Message: "Rendered systemd arguments cannot contain control characters", ExitCode: ExitValidation}
	}

	execParts := []string{systemdQuoteArg(exePath)}
	if inv.Paths.Root != "" {
		execParts = append(execParts, "--home", systemdQuoteArg(inv.Paths.Root))
	}
	execParts = append(execParts, "daemon", "run")
	if hasListen {
		execParts = append(execParts, "--listen", systemdQuoteArg(*listen))
	}
	execStart := strings.Join(execParts, " ")

	unit := strings.Join([]string{
		"[Unit]",
		"Description=Hoopa proxy control-plane daemon",
		"After=network-online.target",
		"Wants=network-online.target",
		"",
		"[Service]",
		"Type=simple",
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
