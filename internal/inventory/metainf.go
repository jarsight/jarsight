package inventory

import (
	"path"
	"regexp"
	"strings"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
)

// reCoroutinesModule matches the .version files of kotlinx.coroutines
// modules, which do not follow the "<group>_<artifact>" convention:
// kotlinx_coroutines_core, kotlinx_coroutines_play_services... are the
// artifacts org.jetbrains.kotlinx:kotlinx-coroutines-core and so on.
var reCoroutinesModule = regexp.MustCompile(`^kotlinx_coroutines_([a-z0-9]+(?:_[a-z0-9]+)*)$`)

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
	if reGradleVersionPlaceholder.MatchString(version) {
		// The library is there; its build just failed to record the
		// version. Report it without one.
		c.add(group, artifact, "", MethodMetaInfVersion, e.Name, finding.ConfidenceHigh)
		return
	}
	if !validVersion(version) {
		c.warn(e.Name, "invalid version %q", truncate(version, 40))
		return
	}
	c.add(group, artifact, version, MethodMetaInfVersion, e.Name, finding.ConfidenceHigh)
}

// reGradleVersionPlaceholder matches what some AndroidX releases (for
// example lifecycle 2.6.x and arch.core 2.2.0) wrote instead of their
// version, because of a bug in their Gradle build: "task
// ':lifecycle:lifecycle-runtime:writeVersionFile' property 'version'".
var reGradleVersionPlaceholder = regexp.MustCompile(`^task ':[A-Za-z0-9:._-]+:writeVersionFile' property 'version'$`)

// splitCoordinates turns "androidx.core_core" into ("androidx.core",
// "core"). Group IDs contain dots and no underscores, so the first
// underscore separates them from the artifact.
func splitCoordinates(base string) (group, artifact string, ok bool) {
	if m := reCoroutinesModule.FindStringSubmatch(base); m != nil {
		return "org.jetbrains.kotlinx", "kotlinx-coroutines-" + strings.ReplaceAll(m[1], "_", "-"), true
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
