package core

import "os"

// BuildMihomoChildEnv allowlists the environment for validation and live exec.
func BuildMihomoChildEnv(homeDir string) []string {
	env := []string{"HOME=" + homeDir}
	for _, key := range []string{"PATH", "TZ", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	return env
}
