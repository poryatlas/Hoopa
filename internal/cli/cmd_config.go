package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

const configUsage = "hoopa config <init|show|set> [--json]"

func configCommand(inv Invocation, args []string) error {
	if len(args) > 0 && args[0] == "set" {
		return setConfig(inv, args[1:])
	}
	if len(args) != 1 {
		return commandUsage("Expected one config operation", configUsage)
	}
	switch args[0] {
	case "init":
		if err := inv.Paths.InitConfig(); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return &store.ErrorInfo{
					Code: "config_exists", ExitCode: ExitValidation,
					Message: "config.yaml already exists. Use hoopa config show to inspect it.",
					Details: map[string]any{},
				}
			}
			return err
		}
		path := filepath.Join(inv.Paths.ConfigDir, store.ConfigFile)
		if inv.JSON {
			return WriteSuccess(inv.Stdout, map[string]any{"created": true, "path": path})
		}
		_, err := fmt.Fprintf(inv.Stdout, "Created %q (0600)\n", store.Redact(path))
		return err
	case "show":
		return showConfig(inv)
	default:
		return commandUsage("Unknown config operation", configUsage)
	}
}

func showConfig(inv Invocation) error {
	lock, err := inv.Paths.LockConfigReadOnly(context.Background())
	if err != nil {
		return err
	}
	cfg, data, err := lock.LoadConfigBytes("")
	closeErr := lock.Close()
	if err != nil {
		// Validation errors may quote an arbitrary YAML key or placeholder.
		return fmt.Errorf("%w: cannot read config.yaml safely. Check its contents, owner and mode (0600)", store.ErrValidation)
	}
	if closeErr != nil {
		return closeErr
	}
	view := configSummary(cfg, data != nil)
	if inv.JSON {
		return WriteSuccess(inv.Stdout, view)
	}
	return yaml.NewEncoder(inv.Stdout).Encode(view)
}

// Only expose validated identifiers, loopback addresses, enums and scalar
// settings. Paths, URLs, bypass lists and profile assignments may be opaque
// secrets, even when their names and values look innocuous.
func configSummary(cfg store.Config, onDisk bool) map[string]any {
	source := "defaults"
	if onDisk {
		source = store.ConfigFile
	}
	profiles := make(map[string]any, len(cfg.Env.Profiles))
	for name, profile := range cfg.Env.Profiles {
		base := profile.Extends
		if base == "" {
			base = "generic"
		}
		profiles[store.RedactIdentifier(name)] = map[string]any{
			"extends": base, "resident_warning": profile.ResidentWarning,
			"extra_env_count": len(profile.ExtraEnv),
		}
	}
	metering, health := cfg.EffectiveMetering(), cfg.EffectiveHealth()
	return map[string]any{
		"source": source, "schema_version": cfg.SchemaVersion,
		"default_route": store.RedactIdentifier(cfg.DefaultRoute),
		"daemon":        map[string]any{"listen": cfg.Daemon.Listen},
		"core": map[string]any{
			"controller_listen": cfg.Core.ControllerListen, "listener_bind": cfg.Core.ListenerBind,
			"startup": cfg.Core.Startup, "log_level": cfg.Core.LogLevel, "geodata_refresh": cfg.Core.GeoDataSources.EffectiveRefresh().Enabled,
		},
		"env": map[string]any{
			"default_no_proxy_count": len(cfg.Env.DefaultNoProxy), "profiles": profiles,
		},
		"probe": map[string]any{
			"timeout_ms": cfg.Probe.TimeoutMS, "concurrency": cfg.Probe.Concurrency,
		},
		"metering": map[string]any{"enabled": metering.Enabled, "guardrails_enabled": metering.Guardrails.Enabled},
		"health":   map[string]any{"refresh_enabled": health.Refresh.Enabled, "outage_enabled": health.Outage.Enabled},
	}
}
