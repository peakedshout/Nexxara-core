package model

import (
	"runtime/debug"
	"strings"
)

const (
	Project = `Nexxara`

	DefaultType = `default`
)

// Version, BuildCommit, and BuildDate are injectable at link time via -ldflags -X.
var (
	Version     = `dev`
	BuildCommit = ``
	BuildDate   = ``
)

func init() {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	if (Version == "" || Version == "dev") &&
		bi.Main.Version != "" && bi.Main.Version != "(devel)" && !strings.HasPrefix(bi.Main.Version, "v0.0.0-") {
		Version = bi.Main.Version
	}
	if BuildCommit == "" {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 7 {
				BuildCommit = s.Value[:min(8, len(s.Value))]
				break
			}
		}
	}
	Version = strings.TrimSpace(Version)
}

const (
	ConfigTagManager ConfigTag = `manager`
	ConfigTagService ConfigTag = `service`
)
