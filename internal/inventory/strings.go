package inventory

import (
	"github.com/jarsight/jarsight/internal/android/dex"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/textscan"
)

// More detection methods.
const (
	MethodDEXString    = "dex-string"
	MethodNativeString = "native-string"
)

// minNativeString is the shortest printable run considered in native code.
const minNativeString = 4

// dexStrings applies the DEX rules to the string tables of the DEX files
// Android loads.
func (c *collector) dexStrings(rules []*rule) {
	for _, e := range c.pkg.DEXFiles() {
		data, err := e.Read()
		if err != nil {
			c.warn(e.Name, "cannot read: %v", err)
			continue
		}
		m := newFileMatcher(rules)
		damaged, err := dex.Strings(data, func(raw []byte) bool {
			m.feed(raw)
			return true
		})
		if err != nil {
			c.warn(e.Name, "cannot read DEX string table: %v", err)
			continue
		}
		if damaged > 0 {
			c.warn(e.Name, "%d damaged strings in DEX string table", damaged)
		}
		c.addMatches(m, e.Name, finding.ComponentLibrary, MethodDEXString)
	}
}

// nativeStrings applies the native rules to the printable strings of the
// shared libraries under lib/<abi>/.
func (c *collector) nativeStrings(rules []*rule) {
	for _, lib := range c.pkg.NativeLibs() {
		data, err := lib.Read()
		if err != nil {
			c.warn(lib.Name, "cannot read: %v", err)
			continue
		}
		m := newFileMatcher(rules)
		textscan.PrintableRuns(data, minNativeString, m.feed)
		c.addMatches(m, lib.Name, finding.ComponentNative, MethodNativeString)
	}
}

func (c *collector) addMatches(m *fileMatcher, path string, typ finding.ComponentType, method string) {
	matches, ambiguous := m.results()
	for _, a := range ambiguous {
		c.warn(path, "%s", a)
	}
	for _, mt := range matches {
		r := mt.rule
		comp := finding.Component{
			Type:     typ,
			Group:    r.Group,
			Name:     r.Name,
			Version:  mt.version,
			CPE:      r.cpeFor(mt.version),
			Evidence: []finding.Evidence{{Method: method, Path: path, Confidence: r.Confidence}},
		}
		if r.Group != "" {
			comp.PURL = finding.MavenPURL(r.Group, r.Name, mt.version)
		} else {
			comp.PURL = finding.GenericPURL(r.Name, mt.version)
		}
		c.comps = append(c.comps, comp)
	}
}
