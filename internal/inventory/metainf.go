package inventory

import (
	"path"
	"strings"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
)

// metaInfAliases maps .version file names that do not follow the
// "<group>_<artifact>" convention to their Maven coordinates.
var metaInfAliases = map[string][2]string{
	"kotlinx_coroutines_core":    {"org.jetbrains.kotlinx", "kotlinx-coroutines-core"},
	"kotlinx_coroutines_android": {"org.jetbrains.kotlinx", "kotlinx-coroutines-android"},
	"kotlinx_coroutines_play_services": {
		"org.jetbrains.kotlinx", "kotlinx-coroutines-play-services",
	},
}

// metaInfVersions reads META-INF/<group>_<artifact>.version files, which
// AndroidX, Material Components and other AAR libraries ship with their
// version, e.g. META-INF/androidx.core_core.version containing "1.13.0".
func (c *collector) metaInfVersions() {
	files := c.pkg.Match(func(name string) bool {
		return path.Dir(name) == "META-INF" && strings.HasSuffix(name, ".version")
	})
	for _, e := range files {
		c.metaInfVersion(e)
	}
}

func (c *collector) metaInfVersion(e *apk.Entry) {
	base := strings.TrimSuffix(path.Base(e.Name), ".version")
	group, artifact, ok := splitCoordinates(base)
	if !ok {
		c.warn(e.Name, "unrecognized library version file name")
		return
	}
	data, ok := c.read(e)
	if !ok {
		return
	}
	version, _, _ := strings.Cut(strings.TrimSpace(string(data)), "\n")
	version = strings.TrimSpace(version)
	if !validVersion(version) {
		c.warn(e.Name, "invalid version %q", truncate(version, 40))
		return
	}
	c.add(group, artifact, version, MethodMetaInfVersion, e.Name, finding.ConfidenceHigh)
}

// splitCoordinates turns "androidx.core_core" into ("androidx.core",
// "core"). Group IDs contain dots and no underscores, so the first
// underscore separates them from the artifact.
func splitCoordinates(base string) (group, artifact string, ok bool) {
	if gav, known := metaInfAliases[base]; known {
		return gav[0], gav[1], true
	}
	group, artifact, found := strings.Cut(base, "_")
	if !found || artifact == "" || !strings.Contains(group, ".") || strings.HasPrefix(group, ".") || strings.HasSuffix(group, ".") {
		return "", "", false
	}
	return group, artifact, true
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
