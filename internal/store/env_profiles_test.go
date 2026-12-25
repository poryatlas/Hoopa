package store

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestUnitStoreEnvProfiles(t *testing.T) {
	root := testRoot(t, filepath.Join(t.TempDir(), "config"))

	cfg := DefaultConfig()
	cfg.Env.Profiles = map[string]EnvProfile{
		"custom-plain": {
			ResidentWarning: true,
			ExtraEnv: map[string]string{
				"APP_PROXY":    "{{proxy_url}}",
				"APP_NO_PROXY": "{{no_proxy}}",
				"APP_ROUTE":    "{{route}}",
				"APP_FLAG":     "1",
			},
		},
		"custom-node": {
			Extends:         "node",
			ResidentWarning: true,
			ExtraEnv: map[string]string{
				"TOOL_PROXY_URL": "proxy={{proxy_url}};route={{route}}",
			},
		},
	}
	if err := WriteConfig(root, cfg); err != nil {
		t.Fatalf("write valid custom env.profiles: %v", err)
	}
	loaded, err := LoadConfig(root)
	if err != nil {
		t.Fatalf("reload valid custom env.profiles: %v", err)
	}
	if loaded.Env.Profiles["custom-plain"].ExtraEnv["APP_PROXY"] != "{{proxy_url}}" ||
		!loaded.Env.Profiles["custom-plain"].ResidentWarning ||
		loaded.Env.Profiles["custom-node"].Extends != "node" {
		t.Fatalf("unexpected reloaded profiles: %+v", loaded.Env.Profiles)
	}

	for _, tc := range []struct {
		name     string
		profiles map[string]EnvProfile
	}{
		{"invalid_name", map[string]EnvProfile{"Bad/Name": {}}},
		{"builtin_generic", map[string]EnvProfile{"generic": {}}},
		{"builtin_node", map[string]EnvProfile{"node": {}}},
		{"builtin_exec", map[string]EnvProfile{"exec": {}}},
		{"builtin_docker", map[string]EnvProfile{"docker": {}}},
		{"builtin_bash", map[string]EnvProfile{"bash": {}}},
		{"bad_extends", map[string]EnvProfile{"app": {Extends: "python"}}},
		{"bad_env_key", map[string]EnvProfile{"app": {ExtraEnv: map[string]string{"1INVALID": "1"}}}},
		{"reserved_http_proxy", map[string]EnvProfile{"app": {ExtraEnv: map[string]string{"HTTP_PROXY": "{{proxy_url}}"}}}},
		{"reserved_hoopa_route", map[string]EnvProfile{"app": {ExtraEnv: map[string]string{"HOOPA_ROUTE": "x"}}}},
		{"reserved_hoopa_home", map[string]EnvProfile{"app": {ExtraEnv: map[string]string{"HOOPA_HOME": "/tmp"}}}},
		{"reserved_challenge", map[string]EnvProfile{"app": {ExtraEnv: map[string]string{"HOOPA_DOCTOR_CHALLENGE": "x"}}}},
		{"reserved_path", map[string]EnvProfile{"app": {ExtraEnv: map[string]string{"PATH": "/bin"}}}},
		{"reserved_node_when_extending_node", map[string]EnvProfile{"app": {Extends: "node", ExtraEnv: map[string]string{"NODE_USE_ENV_PROXY": "0"}}}},
		{"unknown_placeholder", map[string]EnvProfile{"app": {ExtraEnv: map[string]string{"APP_PROXY": "{{proxy}}"}}}},
		{"unclosed_placeholder", map[string]EnvProfile{"app": {ExtraEnv: map[string]string{"APP_PROXY": "{{proxy_url"}}}},
		{"unmatched_close", map[string]EnvProfile{"app": {ExtraEnv: map[string]string{"APP_PROXY": "proxy_url}}"}}}},
		{"newline_value", map[string]EnvProfile{"app": {ExtraEnv: map[string]string{"APP_PROXY": "a\nb"}}}},
		{"nul_value", map[string]EnvProfile{"app": {ExtraEnv: map[string]string{"APP_PROXY": "a\x00b"}}}},
		{"invalid_utf8", map[string]EnvProfile{"app": {ExtraEnv: map[string]string{"APP_PROXY": "\xff"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := DefaultConfig()
			bad.Env.Profiles = tc.profiles
			if err := bad.Validate(); !errors.Is(err, ErrValidation) {
				t.Fatalf("case %s: expected ErrValidation, got %v", tc.name, err)
			}
		})
	}

	// Extending generic allows setting NODE_USE_ENV_PROXY explicitly if desired.
	okCustom := DefaultConfig()
	okCustom.Env.Profiles = map[string]EnvProfile{
		"custom-explicit": {Extends: "generic", ExtraEnv: map[string]string{"NODE_USE_ENV_PROXY": "1"}},
	}
	if err := okCustom.Validate(); err != nil {
		t.Fatalf("generic-extending profile should allow non-reserved node vars: %v", err)
	}
}
