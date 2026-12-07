package finding

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// Category groups findings by the analyzer that produced them.
type Category string

// Finding categories.
const (
	CategoryManifest      Category = "manifest"
	CategoryVulnerability Category = "vulnerability"
	CategorySecret        Category = "secret"
	CategoryTracker       Category = "tracker"
	// CategoryConfiguration covers configuration files other than the
	// manifest, such as Cordova's config.xml.
	CategoryConfiguration Category = "configuration"
	// CategorySigning covers the package's signatures.
	CategorySigning Category = "signing"
	// CategoryNative covers the exploit mitigations of native libraries.
	CategoryNative Category = "native"
	// CategoryNetwork covers servers the app may reach insecurely.
	CategoryNetwork Category = "network"
)

// Location points to where a finding was observed inside the scanned package.
type Location struct {
	// Path is the file inside the package, e.g. "AndroidManifest.xml" or "classes2.dex".
	Path string `json:"path"`
	// Detail narrows the location down, e.g. "activity com.example.MainActivity".
	Detail string `json:"detail,omitempty"`
}

// Vulnerability holds the vulnerability-specific data of a finding.
type Vulnerability struct {
	// ID is the primary advisory identifier, e.g. "GHSA-xxxx-xxxx-xxxx".
	ID string `json:"id"`
	// Aliases are other identifiers for the same issue, e.g. CVE IDs.
	Aliases []string `json:"aliases,omitempty"`
	// ComponentRef is the PURL of the affected component.
	ComponentRef string `json:"componentRef"`
	// FixedVersions lists versions that fix the issue, if known.
	FixedVersions []string `json:"fixedVersions,omitempty"`
	// CVSSVector is the CVSS v3.x base vector, if the advisory has one,
	// and CVSSScore its base score.
	CVSSVector string  `json:"cvssVector,omitempty"`
	CVSSScore  float64 `json:"cvssScore,omitempty"`
}

// Finding is a single issue reported by an analyzer.
type Finding struct {
	// RuleID is a stable identifier of the check, e.g. "JRS-MANIFEST-001".
	RuleID      string   `json:"ruleId"`
	Category    Category `json:"category"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Location    Location `json:"location"`
	// Evidence is a short, redacted excerpt supporting the finding.
	Evidence   string   `json:"evidence,omitempty"`
	References []string `json:"references,omitempty"`
	// Help is the documentation of the rule: what it detects, why it
	// matters and how to fix it. Empty for advisories (CVE, GHSA).
	Help string `json:"help,omitempty"`
	// CWE identifiers, e.g. "CWE-489".
	CWE []string `json:"cwe,omitempty"`
	// MAS maps the finding to the OWASP Mobile Application Security
	// standard; nil if it has no mapping.
	MAS *MAS `json:"mas,omitempty"`
	// Vulnerability is set only for findings of CategoryVulnerability.
	Vulnerability *Vulnerability `json:"vulnerability,omitempty"`
}

// MAS holds the OWASP Mobile Application Security identifiers of a
// finding (https://mas.owasp.org).
type MAS struct {
	// MASVS are the controls of the verification standard the finding
	// fails, e.g. "MASVS-NETWORK-1".
	MASVS []string `json:"masvs"`
	// MASWE are the weaknesses the finding is an instance of, e.g.
	// "MASWE-0026".
	MASWE []string `json:"maswe,omitempty"`
	// MASTG are the tests of the testing guide that the check automates,
	// e.g. "MASTG-TEST-0235".
	MASTG []string `json:"mastg,omitempty"`
}

// Clone returns a deep copy of m.
func (m MAS) Clone() MAS {
	return MAS{MASVS: slices.Clone(m.MASVS), MASWE: slices.Clone(m.MASWE), MASTG: slices.Clone(m.MASTG)}
}

// IDs returns all the identifiers, controls first.
func (m *MAS) IDs() []string {
	if m == nil {
		return nil
	}
	return slices.Concat(m.MASVS, m.MASWE, m.MASTG)
}

// ComponentType classifies an inventory component.
type ComponentType string

// Component types.
const (
	ComponentLibrary ComponentType = "library" // JVM library (Maven coordinates)
	ComponentNative  ComponentType = "native"  // native shared library (.so)
	// ComponentJavaScript is a JavaScript library bundled as a file, as in
	// hybrid apps (Cordova, Capacitor, React Native...).
	ComponentJavaScript ComponentType = "javascript"
	// ComponentCordovaPlugin is a Cordova plugin, an npm package.
	ComponentCordovaPlugin ComponentType = "cordova-plugin"
)

// Confidence expresses how reliable a component detection is.
type Confidence string

// Confidence levels.
const (
	ConfidenceHigh   Confidence = "high"   // explicit metadata, e.g. META-INF/*.version
	ConfidenceMedium Confidence = "medium" // version string found in code
	ConfidenceLow    Confidence = "low"    // heuristic match
)

// Evidence records how and where a component was detected.
type Evidence struct {
	// Method is the detector name, e.g. "meta-inf-version" or "dex-string".
	Method     string     `json:"method"`
	Path       string     `json:"path"`
	Confidence Confidence `json:"confidence"`
}

// Component is an entry of the package's software inventory.
type Component struct {
	Type ComponentType `json:"type"`
	// Group is the Maven group ID; empty for native components.
	Group   string `json:"group,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	// PURL is the package URL that identifies the component.
	PURL string `json:"purl"`
	// CPE is the CPE 2.3 name, set for components tracked in the NVD by
	// CPE rather than by package URL (typically native libraries).
	CPE      string     `json:"cpe,omitempty"`
	Evidence []Evidence `json:"evidence,omitempty"`
}

// Target describes the scanned package.
type Target struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	// Format is what was scanned: FormatAPK (an APK, or a base APK and
	// its splits, given as files or in a bundle file such as .apks) or
	// FormatAAB (an Android App Bundle).
	Format      string `json:"format"`
	PackageName string `json:"packageName,omitempty"`
	VersionName string `json:"versionName,omitempty"`
	VersionCode string `json:"versionCode,omitempty"`
	MinSDK      int    `json:"minSdk,omitempty"`
	TargetSDK   int    `json:"targetSdk,omitempty"`
	// Frameworks lists the cross-platform frameworks and engines found in
	// the app (Flutter, React Native, Cordova...): what it is built with,
	// or what an embedded SDK brings (e.g. React Native inside the Jitsi
	// Meet SDK). Empty when none is recognized.
	Frameworks []Framework `json:"frameworks,omitempty"`
	// Splits are the split APKs scanned with the base APK, by file name or
	// by entry name inside a bundle. Paths in findings and evidence from a
	// split start with its name and "!".
	Splits []string `json:"splits,omitempty"`
	// Modules are the modules of an app bundle other than base (dynamic
	// features, asset packs). Paths in findings are paths in the bundle.
	Modules []string `json:"modules,omitempty"`
	// Signing describes the package's signatures, nil if none was read.
	// For an app bundle it is the upload key's signature; Google Play
	// signs the APKs it delivers with the app signing key.
	Signing *Signing `json:"signing,omitempty"`
	// Mapping describes the R8/ProGuard mapping used to recognize renamed
	// classes, nil if none was used.
	Mapping *Mapping `json:"mapping,omitempty"`
	// Permissions are the permissions the app requests, listed for review.
	Permissions []Permission `json:"permissions,omitempty"`
}

// Target formats.
const (
	FormatAPK = "apk"
	FormatAAB = "aab"
)

// Mapping sources.
const (
	// MappingFile is a mapping file given with --mapping.
	MappingFile = "file"
	// MappingBundle is the mapping an app bundle carries in its metadata.
	MappingBundle = "bundle"
)

// Mapping is the R8/ProGuard mapping used for a scan.
type Mapping struct {
	// Source is MappingFile or MappingBundle.
	Source string `json:"source"`
	// Path is the mapping file, or its entry in the bundle.
	Path string `json:"path"`
	// ID is the R8 map ID of the mapping, "" if it has none.
	ID string `json:"id,omitempty"`
	// Verified is true when the app's code records the same R8 map ID,
	// which proves the mapping belongs to this build.
	Verified bool `json:"verified"`
	// Renamed is the number of renamed classes in the mapping.
	Renamed int `json:"renamedClasses"`
}

// Permission protections worth reviewing.
const (
	// PermissionDangerous is a runtime permission: private data or device
	// features (location, camera, contacts...).
	PermissionDangerous = "dangerous"
	// PermissionSpecial is granted in the system settings or restricted by
	// Google Play (draw over other apps, install apps, all files...).
	PermissionSpecial = "special"
)

// Permission is a permission requested by the app.
type Permission struct {
	Name string `json:"name"`
	// Protection is PermissionDangerous, PermissionSpecial or empty.
	Protection string `json:"protection,omitempty"`
}

// Signing lists the signature schemes present in a package and the
// certificates of its signers. Signatures are read, not verified.
type Signing struct {
	// Schemes are the signature schemes found: "v1", "v2", "v3", "v3.1".
	Schemes      []string      `json:"schemes"`
	Certificates []Certificate `json:"certificates,omitempty"`
}

// Certificate is a signer's X.509 certificate.
type Certificate struct {
	Subject string `json:"subject"`
	// SHA256 is the hex-encoded SHA-256 fingerprint of the DER certificate,
	// as apksigner and Google Play show it.
	SHA256       string    `json:"sha256"`
	NotBefore    time.Time `json:"notBefore"`
	NotAfter     time.Time `json:"notAfter"`
	KeyAlgorithm string    `json:"keyAlgorithm"`
	KeyBits      int       `json:"keyBits,omitempty"`
	// Schemes are the signature schemes this certificate signs with.
	Schemes []string `json:"schemes"`
}

// Framework is a technology the app is built with.
type Framework struct {
	// Name is the framework's name, e.g. "Flutter".
	Name string `json:"name"`
	// Evidence is the file inside the package that identifies it.
	Evidence string `json:"evidence"`
}

// Warning is an anomaly met during the scan that is not a security finding
// by itself, e.g. a tampered archive entry or an unresolvable reference.
// Warnings can reveal anti-analysis tricks and explain missing results.
type Warning struct {
	// Path is the file inside the package the warning refers to, if any.
	Path    string `json:"path,omitempty"`
	Message string `json:"message"`
}

// Result is the complete output of a scan.
type Result struct {
	Target     Target      `json:"target"`
	Components []Component `json:"components"`
	Findings   []Finding   `json:"findings"`
	Warnings   []Warning   `json:"warnings,omitempty"`
	// Notices are attributions that reports must reproduce, e.g. the
	// credit required by the license of the tracker database.
	Notices []string `json:"notices,omitempty"`
}

// Filter returns the findings at or above min, without modifying r.
func (r *Result) Filter(minSeverity Severity) []Finding {
	out := make([]Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if f.Severity >= minSeverity {
			out = append(out, f)
		}
	}
	return out
}

// Ignore removes the findings whose rule ID, or vulnerability ID or alias
// (e.g. a CVE), is in ids, compared case-insensitively, and returns how
// many it removed.
func (r *Result) Ignore(ids []string) int {
	if len(ids) == 0 {
		return 0
	}
	match := func(id string) bool {
		return slices.ContainsFunc(ids, func(x string) bool { return strings.EqualFold(x, id) })
	}
	kept := r.Findings[:0]
	for _, f := range r.Findings {
		ignored := match(f.RuleID)
		if v := f.Vulnerability; v != nil && !ignored {
			ignored = match(v.ID) || slices.ContainsFunc(v.Aliases, match)
		}
		if !ignored {
			kept = append(kept, f)
		}
	}
	n := len(r.Findings) - len(kept)
	clear(r.Findings[len(kept):])
	r.Findings = kept
	return n
}

// Sort orders findings (most severe first, then by category, rule, path,
// detail) and components (by type, group, name, version) so that output is
// deterministic.
func (r *Result) Sort() {
	slices.SortStableFunc(r.Findings, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(b.Severity, a.Severity),
			cmp.Compare(a.Category, b.Category),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Location.Path, b.Location.Path),
			cmp.Compare(a.Location.Detail, b.Location.Detail),
		)
	})
	slices.SortStableFunc(r.Components, func(a, b Component) int {
		return cmp.Or(
			cmp.Compare(a.Type, b.Type),
			cmp.Compare(a.Group, b.Group),
			cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Version, b.Version),
		)
	})
}

// DropUnversioned removes the components without a version whose type,
// group and name also appear with a version: the versioned detection is
// more precise. The order is kept.
func DropUnversioned(cs []Component) []Component {
	type key struct{ typ, group, name string }
	versioned := map[key]bool{}
	for _, c := range cs {
		if c.Version != "" {
			versioned[key{string(c.Type), c.Group, c.Name}] = true
		}
	}
	out := cs[:0]
	for _, c := range cs {
		if c.Version == "" && versioned[key{string(c.Type), c.Group, c.Name}] {
			continue
		}
		out = append(out, c)
	}
	return out
}
