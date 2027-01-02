// Package buildinfo exposes only public, reproducible release metadata.
package buildinfo

import (
	"runtime"
	"runtime/debug"
)

const Version = "0.2.3"

// Revision is set by the archive build, which runs outside the Git checkout.
var Revision string

type Info struct {
	Version  string `json:"version"`
	Revision string `json:"revision"`
	Modified bool   `json:"modified"`
	Platform string `json:"platform"`
	Go       string `json:"go"`
}

func Current() Info {
	v := Info{Version: Version, Revision: Revision, Platform: runtime.GOOS + "/" + runtime.GOARCH, Go: runtime.Version()}
	if v.Revision == "" {
		v.Revision = "unknown"
		if build, ok := debug.ReadBuildInfo(); ok {
			for _, setting := range build.Settings {
				switch setting.Key {
				case "vcs.revision":
					v.Revision = setting.Value
				case "vcs.modified":
					v.Modified = setting.Value == "true"
				}
			}
		}
	}
	return v
}
