// Package inventory builds the software inventory of a package: the
// libraries it bundles and their versions, from metadata files and
// version strings left in the APK.
package inventory

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
)

// Detection methods, recorded as component evidence.
const (
	MethodMetaInfVersion = "meta-inf-version"
	MethodProperties     = "properties"
)

// maxMetadataSize bounds the size of the small metadata files read here.
const maxMetadataSize = 64 << 10

// Result is the inventory of a package.
type Result struct {
	Components []finding.Component
	Warnings   []finding.Warning
}

type collector struct {
	pkg      *apk.Package
	opts     Options
	comps    []finding.Component
	warnings []finding.Warning
}

func (c *collector) warn(path, format string, args ...any) {
	c.warnings = append(c.warnings, finding.Warning{Path: path, Message: fmt.Sprintf(format, args...)})
}

// read reads a small metadata entry, warning and returning false if it is
// too big or unreadable.
func (c *collector) read(e *apk.Entry) ([]byte, bool) {
	if e.Size > maxMetadataSize {
		c.warn(e.Name, "metadata file too large (%d bytes); skipped", e.Size)
		return nil, false
	}
	data, err := e.Read()
	if err != nil {
		c.warn(e.Name, "cannot read: %v", err)
		return nil, false
	}
	if len(data) > maxMetadataSize {
		c.warn(e.Name, "metadata file too large; skipped")
		return nil, false
	}
	return data, true
}

// add records a component found by one detector.
func (c *collector) add(group, name, version, method, path string, conf finding.Confidence) {
	comp := finding.Component{
		Type:     finding.ComponentLibrary,
		Group:    group,
		Name:     name,
		Version:  version,
		Evidence: []finding.Evidence{{Method: method, Path: path, Confidence: conf}},
	}
	if group != "" {
		comp.PURL = finding.MavenPURL(group, name, version)
	} else {
		comp.PURL = finding.GenericPURL(name, version)
	}
	c.comps = append(c.comps, comp)
}

// Options configures Collect.
type Options struct {
	// Native, if set, is called with the contents of each native library
	// read for the inventory, so that other checks need not decompress
	// it again. It runs in the caller's goroutine; data must not be kept.
	Native func(lib apk.NativeLib, data []byte)
}

// Collect runs every detector over the package.
func Collect(pkg *apk.Package) *Result {
	return CollectWith(pkg, Options{})
}

// CollectWith is Collect with options.
func CollectWith(pkg *apk.Package, opts Options) *Result {
	c := &collector{pkg: pkg, opts: opts}
	rules := defaultRules()
	c.metaInfVersions()
	c.rootProperties()
	c.dexStrings(rules.dex, defaultPackageRules())
	c.nativeStrings(rules.native)
	return &Result{Components: finding.DropUnversioned(merge(c.comps)), Warnings: c.warnings}
}

// merge combines components with the same coordinates and version,
// concatenating their evidence, and returns them sorted.
func merge(comps []finding.Component) []finding.Component {
	type key struct{ typ, group, name, version string }
	index := map[key]int{}
	var out []finding.Component
	for _, comp := range comps {
		k := key{string(comp.Type), comp.Group, comp.Name, comp.Version}
		if i, ok := index[k]; ok {
			out[i].Evidence = append(out[i].Evidence, comp.Evidence...)
			continue
		}
		index[k] = len(out)
		out = append(out, comp)
	}
	slices.SortFunc(out, func(a, b finding.Component) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Group, b.Group), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	})
	return out
}

// reVersion accepts the version strings libraries publish: it starts with
// a digit and uses Maven's usual separators and qualifiers.
var reVersion = regexp.MustCompile(`^[0-9][0-9A-Za-z.+_-]{0,63}$`)

// validVersion reports whether v looks like a version number.
func validVersion(v string) bool {
	return reVersion.MatchString(v)
}
