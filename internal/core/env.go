package core

import "os"

// BuildMihomoChildEnv allowlists the environment for validation and live exec.
// It never inherits ambient SAFE_PATHS from the caller environment.
func BuildMihomoChildEnv(homeDir string) []string {
	return BuildMihomoChildEnvWithSafePaths(homeDir, "")
}

// BuildMihomoChildEnvWithSafePaths builds the strict Mihomo child allowlist
// and, when safePaths is non-empty, sets SAFE_PATHS exclusively to that
// Hoopa-controlled directory (never inheriting ambient SAFE_PATHS).
func BuildMihomoChildEnvWithSafePaths(homeDir, safePaths string) []string {
	env := []string{"HOME=" + homeDir}
	for _, key := range []string{"PATH", "TZ", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	if safePaths != "" {
		env = append(env, "SAFE_PATHS="+safePaths)
	}
	return env
}
