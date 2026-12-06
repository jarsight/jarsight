package framework

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"unicode/utf8"

	"github.com/jarsight/jarsight/internal/android"
	"github.com/jarsight/jarsight/internal/android/axml"
	"github.com/jarsight/jarsight/internal/android/resfile"
	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
)

// Rule identifiers. They are stable: never renumber or reuse them.
const (
	RuleNavigationAnySite = "JRS-CORDOVA-001"
	RuleAccessAnyOrigin   = "JRS-CORDOVA-002"
	RuleIntentAnyURL      = "JRS-CORDOVA-003"
	RuleInsecureFileMode  = "JRS-CORDOVA-004"
	RuleNavigationHTTP    = "JRS-CORDOVA-005"
)

const (
	// ConventionalConfigPath is where Cordova's config.xml ends up when
	// resource paths are not obfuscated.
	ConventionalConfigPath = "res/xml/config.xml"
	resourcesPath          = "resources.arsc"
	configResource         = "xml/config"
	allowListDoc           = "https://cordova.apache.org/docs/en/latest/guide/appdev/allowlist/"
	configDoc              = "https://cordova.apache.org/docs/en/latest/config_ref/"
)

// Result is the outcome of the framework analysis.
type Result struct {
	Frameworks []finding.Framework
	Findings   []finding.Finding
	Warnings   []finding.Warning
}

// Analyze detects the app's frameworks and, for Cordova apps, checks
// config.xml.
func Analyze(pkg *apk.Package) *Result {
	res := &Result{Frameworks: Detect(pkg)}
	for _, f := range res.Frameworks {
		if f.Name == Cordova {
			checkCordova(pkg, res)
			break
		}
	}
	return res
}

func (r *Result) warn(path, format string, args ...any) {
	r.Warnings = append(r.Warnings, finding.Warning{Path: path, Message: fmt.Sprintf(format, args...)})
}

// configPath finds config.xml through the resource table, which knows its
// real (possibly obfuscated) path, or falls back to the conventional path.
func configPath(pkg *apk.Package) string {
	raw, err := pkg.ReadFile(resourcesPath)
	if err == nil {
		if table, err := resfile.Table(pkg, raw); err == nil {
			found := ""
			table.ForEachString(func(_ uint32, name, s string) {
				if name == configResource && strings.HasSuffix(s, ".xml") && (found == "" || s < found) {
					found = s
				}
			})
			if found != "" {
				if _, ok := pkg.Lookup(found); ok {
					return found
				}
			}
		}
	}
	if _, ok := pkg.Lookup(ConventionalConfigPath); ok {
		return ConventionalConfigPath
	}
	return ""
}

func checkCordova(pkg *apk.Package, res *Result) {
	path := configPath(pkg)
	if path == "" {
		res.warn("", "Cordova app without config.xml; its allow list was not checked")
		return
	}
	data, err := pkg.ReadFile(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			res.warn(path, "cannot read Cordova configuration: %v", err)
		}
		return
	}
	doc, err := resfile.XML(pkg, data)
	if err != nil {
		res.warn(path, "cannot parse Cordova configuration: %v", err)
		return
	}
	for _, w := range doc.Warnings {
		res.warn(path, "%s", w)
	}
	if doc.Root == nil || doc.Root.Name != "widget" {
		res.warn(path, "Cordova configuration has no <widget> root element; not checked")
		return
	}
	c := &cordovaChecker{path: path}
	c.check(doc.Root)
	res.Findings = append(res.Findings, c.out...)
}

type cordovaChecker struct {
	path string
	out  []finding.Finding
	// seen avoids reporting the same rule twice for the same value.
	seen map[string]bool
}

func (c *cordovaChecker) add(f finding.Finding, el *axml.Element) {
	key := f.RuleID + "\x00" + f.Evidence
	if c.seen == nil {
		c.seen = map[string]bool{}
	}
	if c.seen[key] {
		return
	}
	c.seen[key] = true
	f.Category = finding.CategoryConfiguration
	f.Location = finding.Location{Path: c.path, Detail: elementDetail(el)}
	c.out = append(c.out, f)
}

// maxValue caps attribute values quoted in evidence: they come from the
// app and could be arbitrarily long.
const maxValue = 120

func short(s string) string {
	if len(s) <= maxValue {
		return s
	}
	n := maxValue
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func elementDetail(el *axml.Element) string {
	if el.Line == 0 {
		return el.Name
	}
	return fmt.Sprintf("%s (line %d)", el.Name, el.Line)
}

// attr returns an attribute without namespace as a string, as Cordova
// reads it.
func attr(el *axml.Element, name string) string {
	a, ok := el.AttrByName("", name)
	if !ok {
		return ""
	}
	if a.Value.Type == android.TypeIntBool && a.Value.Str == "" {
		if a.Value.Data != 0 {
			return "true"
		}
		return "false"
	}
	return strings.TrimSpace(a.Value.Str)
}

// anyHost reports whether a Cordova URL pattern matches every host: "*",
// "*://*", "http://*/*", "https://*"...
func anyHost(pattern string) bool {
	if pattern == "*" {
		return true
	}
	_, rest, ok := strings.Cut(pattern, "://")
	if !ok {
		return false
	}
	host, _, _ := strings.Cut(rest, "/")
	return host == "*"
}

func (c *cordovaChecker) check(widget *axml.Element) {
	// Elements may also sit inside <platform name="android">.
	elements := widget.Children
	for _, p := range widget.ChildrenNamed("platform") {
		if attr(p, "name") == "android" {
			elements = append(elements, p.Children...)
		}
	}
	for _, el := range elements {
		switch el.Name {
		case "allow-navigation":
			c.navigation(el, attr(el, "href"))
		case "access":
			c.access(el, attr(el, "origin"))
		case "allow-intent":
			c.intent(el, attr(el, "href"))
		case "preference":
			c.preference(el, attr(el, "name"), attr(el, "value"))
		}
	}
}

func (c *cordovaChecker) navigation(el *axml.Element, href string) {
	switch {
	case anyHost(href):
		c.add(finding.Finding{
			RuleID:   RuleNavigationAnySite,
			Severity: finding.SeverityHigh,
			Title:    "Cordova WebView can navigate to any site",
			Description: "An <allow-navigation> entry matches every host. Any page the WebView is sent to, " +
				"through a link, a redirect or injected content, is loaded inside the app and can call its " +
				"Cordova plugins through the JavaScript bridge. List only the app's own origins.",
			Evidence:   fmt.Sprintf(`<allow-navigation href="%s"/>`, short(href)),
			CWE:        []string{"CWE-749"},
			References: []string{allowListDoc},
		}, el)
	case strings.HasPrefix(strings.ToLower(href), "http://"):
		c.add(finding.Finding{
			RuleID:   RuleNavigationHTTP,
			Severity: finding.SeverityMedium,
			Title:    "Cordova WebView can navigate to a cleartext (http) site",
			Description: "An <allow-navigation> entry allows an http:// origin. Pages from it travel unencrypted, " +
				"so anyone on the network can change them, and they run inside the app with access to its " +
				"Cordova plugins. Use https://.",
			Evidence:   fmt.Sprintf(`<allow-navigation href="%s"/>`, short(href)),
			CWE:        []string{"CWE-319"},
			References: []string{allowListDoc},
		}, el)
	}
}

func (c *cordovaChecker) access(el *axml.Element, origin string) {
	if !anyHost(origin) {
		return
	}
	c.add(finding.Finding{
		RuleID: RuleAccessAnyOrigin,
		// LOW: the default Cordova template ships it, and since
		// cordova-android 4 it no longer controls navigation.
		Severity: finding.SeverityLow,
		Title:    "Cordova app can reach any network origin",
		Description: `<access origin="*"> lets the app's web code send requests to and load resources from any ` +
			"server. Combined with a script injection, it lets an attacker exfiltrate data or load code from " +
			"anywhere. List only the servers the app needs.",
		Evidence:   fmt.Sprintf(`<access origin="%s"/>`, short(origin)),
		CWE:        []string{"CWE-942"},
		References: []string{allowListDoc},
	}, el)
}

func (c *cordovaChecker) intent(el *axml.Element, href string) {
	if href != "*" {
		return
	}
	c.add(finding.Finding{
		RuleID:   RuleIntentAnyURL,
		Severity: finding.SeverityLow,
		Title:    "Cordova app can open any URL in other apps",
		Description: `<allow-intent href="*"> lets the web code hand any URL, with any scheme, to other apps ` +
			"through intents. Allow only the schemes the app needs, such as https:, tel: or mailto:.",
		Evidence:   `<allow-intent href="*"/>`,
		References: []string{allowListDoc},
	}, el)
}

func (c *cordovaChecker) preference(el *axml.Element, name, value string) {
	if !strings.EqualFold(name, "AndroidInsecureFileModeEnabled") || !strings.EqualFold(value, "true") {
		return
	}
	c.add(finding.Finding{
		RuleID:   RuleInsecureFileMode,
		Severity: finding.SeverityMedium,
		Title:    "Cordova app loads its pages from file:// URLs",
		Description: "AndroidInsecureFileModeEnabled is true, so the app is served from file:// as before " +
			"cordova-android 10, with file access from its pages enabled. A script injection in the app can " +
			"then read local files. Remove the preference to serve the app from https://localhost.",
		Evidence:   fmt.Sprintf(`<preference name="%s" value="%s"/>`, short(name), short(value)),
		CWE:        []string{"CWE-552"},
		References: []string{configDoc},
	}, el)
}
