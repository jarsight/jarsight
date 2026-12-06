package manifest

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/jarsight/jarsight/internal/android"
	"github.com/jarsight/jarsight/internal/android/arsc"
	"github.com/jarsight/jarsight/internal/android/resfile"
	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
)

// ResourcesPath is the location of the compiled resource table.
const ResourcesPath = "resources.arsc"

// conventionalNSCPath is where aapt2 puts @xml/network_security_config
// when resource paths are not obfuscated.
const conventionalNSCPath = "res/xml/network_security_config.xml"

// Result is the outcome of analyzing a package's manifest.
type Result struct {
	Manifest *Manifest
	// NSC is the network security configuration, nil if absent or unreadable.
	NSC *NetworkSecurityConfig
	// NSCPath is the entry the configuration was read from.
	NSCPath  string
	Findings []finding.Finding
	Warnings []finding.Warning
}

// Analyze decodes the package's manifest and network security
// configuration and checks them. It fails only if the manifest itself
// cannot be read; other problems are reported as warnings.
func Analyze(pkg *apk.Package) (*Result, error) {
	res := &Result{}
	warn := func(path, format string, args ...any) {
		res.Warnings = append(res.Warnings, finding.Warning{Path: path, Message: fmt.Sprintf(format, args...)})
	}

	data, err := pkg.ReadFile(apk.ManifestPath)
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	doc, err := resfile.XML(pkg, data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", apk.ManifestPath, err)
	}
	for _, w := range doc.Warnings {
		warn(apk.ManifestPath, "%s", w)
	}

	table := loadTable(pkg, warn)

	d := &decoder{table: table}
	m, err := d.decode(doc)
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", apk.ManifestPath, err)
	}
	for _, w := range d.warnings {
		warn(apk.ManifestPath, "%s", w)
	}
	res.Manifest = m

	nscValue := m.Application.NetworkSecurityConfig
	nscDeclared := nscValue.Type != android.TypeNull
	if nscDeclared {
		res.NSCPath, res.NSC = loadNSC(pkg, table, nscValue, warn)
	}

	c := &checker{
		m:            m,
		manifestPath: apk.ManifestPath,
		nscDeclared:  nscDeclared,
		nsc:          res.NSC,
		nscPath:      res.NSCPath,
	}
	res.Findings = c.run()
	return res, nil
}

// Read decodes the package's manifest without checking it, e.g. to tell
// a base APK from its splits. Resource references are left unresolved.
func Read(pkg *apk.Package) (*Manifest, error) {
	data, err := pkg.ReadFile(apk.ManifestPath)
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	doc, err := resfile.XML(pkg, data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", apk.ManifestPath, err)
	}
	d := &decoder{}
	return d.decode(doc)
}

type warnFunc func(path, format string, args ...any)

// loadTable reads resources.arsc, or returns nil if it is missing or broken.
func loadTable(pkg *apk.Package, warn warnFunc) *arsc.Table {
	raw, err := pkg.ReadFile(ResourcesPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		warn(ResourcesPath, "cannot read resource table: %v", err)
		return nil
	}
	table, err := resfile.Table(pkg, raw)
	if err != nil {
		warn(ResourcesPath, "cannot parse resource table: %v", err)
		return nil
	}
	for _, w := range table.Warnings {
		warn(ResourcesPath, "%s", w)
	}
	return table
}

// loadNSC finds, reads and parses the network security configuration
// referenced by the manifest.
func loadNSC(pkg *apk.Package, table *arsc.Table, v android.Value, warn warnFunc) (string, *NetworkSecurityConfig) {
	path := nscPath(table, v)
	if path == "" {
		if _, ok := pkg.Lookup(conventionalNSCPath); !ok {
			warn(apk.ManifestPath, "cannot resolve android:networkSecurityConfig (%#x); network security checks skipped", v.Data)
			return "", nil
		}
		warn(apk.ManifestPath, "cannot resolve android:networkSecurityConfig (%#x); using %s by convention", v.Data, conventionalNSCPath)
		path = conventionalNSCPath
	}

	data, err := pkg.ReadFile(path)
	if err != nil {
		warn(path, "cannot read network security configuration: %v", err)
		return path, nil
	}
	doc, err := resfile.XML(pkg, data)
	if err != nil {
		warn(path, "cannot parse network security configuration: %v", err)
		return path, nil
	}
	for _, w := range doc.Warnings {
		warn(path, "%s", w)
	}
	if doc.Root.Name != "network-security-config" {
		warn(path, "root element is <%s>, not <network-security-config>", doc.Root.Name)
		return path, nil
	}
	return path, parseNSC(doc)
}

// nscPath resolves the networkSecurityConfig attribute to an entry path.
func nscPath(table *arsc.Table, v android.Value) string {
	if v.Type == android.TypeString {
		return v.Str
	}
	if table == nil || !v.IsReference() {
		return ""
	}
	r, ok := table.Resolve(v)
	if !ok || r.Type != android.TypeString {
		return ""
	}
	return r.Str
}
