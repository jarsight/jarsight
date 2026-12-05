package manifest

import (
	"fmt"
	"strings"

	"github.com/jarsight/jarsight/internal/finding"
)

// Rule identifiers. They are stable: never renumber or reuse them.
const (
	RuleDebuggable  = "JRS-MANIFEST-001"
	RuleAllowBackup = "JRS-MANIFEST-002"
	RuleCleartext   = "JRS-MANIFEST-003"
	RuleExported    = "JRS-MANIFEST-004"
	RuleMinSDK      = "JRS-MANIFEST-005"
	RuleUserCA      = "JRS-MANIFEST-006"
)

const docsBase = "https://developer.android.com/"

// checker evaluates the rules over a decoded manifest and its network
// security configuration.
type checker struct {
	m            *Manifest
	manifestPath string
	// nscDeclared is true when the manifest sets networkSecurityConfig.
	nscDeclared bool
	// nsc is the parsed configuration, nil if absent or unreadable.
	nsc     *NetworkSecurityConfig
	nscPath string
	out     []finding.Finding
}

func (c *checker) add(f finding.Finding) {
	f.Category = finding.CategoryManifest
	if f.Location.Path == "" {
		f.Location.Path = c.manifestPath
	}
	c.out = append(c.out, f)
}

func appDetail(app *Application) string {
	return lineDetail("application", app.Line)
}

func lineDetail(what string, line uint32) string {
	if line == 0 {
		return what
	}
	return fmt.Sprintf("%s (line %d)", what, line)
}

func (c *checker) run() []finding.Finding {
	c.debuggable()
	c.allowBackup()
	c.cleartext()
	c.exported()
	c.minSDK()
	c.userCAs()
	return c.out
}

func (c *checker) debuggable() {
	app := &c.m.Application
	if app.Debuggable == nil || !*app.Debuggable {
		return
	}
	c.add(finding.Finding{
		RuleID:   RuleDebuggable,
		Severity: finding.SeverityHigh,
		Title:    "Application is debuggable",
		Description: "android:debuggable is true. Anyone with physical or ADB access can attach a debugger, " +
			"run code as the app (run-as) and read its private data. Release builds must not be debuggable.",
		Location:   finding.Location{Detail: appDetail(app)},
		Evidence:   `android:debuggable="true"`,
		CWE:        []string{"CWE-489"},
		References: []string{docsBase + "guide/topics/manifest/application-element#debug"},
	})
}

func (c *checker) allowBackup() {
	app := &c.m.Application
	if app.AllowBackup != nil && !*app.AllowBackup {
		return
	}
	f := finding.Finding{
		RuleID:     RuleAllowBackup,
		Location:   finding.Location{Detail: appDetail(app)},
		CWE:        []string{"CWE-530"},
		References: []string{docsBase + "guide/topics/manifest/application-element#allowbackup"},
	}
	desc := "App data is included in backups and device-to-device transfers, where it may be extracted " +
		"from the backup or restored onto another device."
	if app.AllowBackup == nil {
		f.Severity = finding.SeverityLow
		f.Title = "Application data can be backed up (default)"
		f.Description = "android:allowBackup is not set and defaults to true. " + desc
		f.Evidence = "android:allowBackup not set"
	} else {
		f.Severity = finding.SeverityMedium
		f.Title = "Application data can be backed up"
		f.Description = "android:allowBackup is true. " + desc
		f.Evidence = `android:allowBackup="true"`
	}
	if app.BackupRules {
		f.Severity = finding.SeverityLow
		f.Description += " Backup rules (fullBackupContent or dataExtractionRules) are defined: review which files they include."
	}
	c.add(f)
}

func (c *checker) cleartext() {
	m := c.m
	refs := []string{
		docsBase + "privacy-and-security/security-config#CleartextTrafficPermitted",
		docsBase + "guide/topics/manifest/application-element#usesCleartextTraffic",
	}
	const desc = "Unencrypted HTTP traffic can be read and modified by anyone on the network path."

	if c.nscDeclared {
		if c.nsc == nil {
			return // unreadable configuration; reported as a warning
		}
		basePermits := defaultCleartext(m.TargetSDK)
		explicit := c.nsc.Base != nil && c.nsc.Base.CleartextPermitted != nil
		if explicit {
			basePermits = *c.nsc.Base.CleartextPermitted
		}
		if basePermits {
			f := finding.Finding{
				RuleID:     RuleCleartext,
				Location:   finding.Location{Path: c.nscPath, Detail: "base-config"},
				CWE:        []string{"CWE-319"},
				References: refs,
			}
			if explicit {
				f.Severity = finding.SeverityMedium
				f.Title = "Cleartext traffic permitted for all domains"
				f.Description = "The network security configuration sets cleartextTrafficPermitted=\"true\" in base-config. " + desc
				f.Evidence = `<base-config cleartextTrafficPermitted="true">`
				f.Location.Detail = lineDetail("base-config", c.nsc.Base.Line)
			} else {
				f.Severity = finding.SeverityLow
				f.Title = "Cleartext traffic permitted for all domains (default)"
				f.Description = fmt.Sprintf("The network security configuration does not set cleartextTrafficPermitted "+
					"in base-config, and it defaults to true for targetSdkVersion %d (< %d). %s", m.TargetSDK, APIPie, desc)
				f.Evidence = fmt.Sprintf("targetSdkVersion=%d", m.TargetSDK)
			}
			c.add(f)
			return
		}
		for _, d := range c.nsc.Domains {
			if d.CleartextPermitted == nil || !*d.CleartextPermitted {
				continue
			}
			c.add(finding.Finding{
				RuleID:      RuleCleartext,
				Severity:    finding.SeverityLow,
				Title:       "Cleartext traffic permitted for some domains",
				Description: "The network security configuration permits cleartext traffic for: " + domainList(d.Domains) + ". " + desc,
				Location:    finding.Location{Path: c.nscPath, Detail: lineDetail("domain-config", d.Line)},
				Evidence:    `<domain-config cleartextTrafficPermitted="true">`,
				CWE:         []string{"CWE-319"},
				References:  refs,
			})
		}
		return
	}

	app := &m.Application
	f := finding.Finding{
		RuleID:     RuleCleartext,
		Location:   finding.Location{Detail: appDetail(app)},
		CWE:        []string{"CWE-319"},
		References: refs,
	}
	switch {
	case app.UsesCleartextTraffic != nil && *app.UsesCleartextTraffic:
		f.Severity = finding.SeverityMedium
		f.Title = "Cleartext traffic permitted"
		f.Description = "android:usesCleartextTraffic is true. " + desc
		f.Evidence = `android:usesCleartextTraffic="true"`
	case app.UsesCleartextTraffic == nil && defaultCleartext(m.TargetSDK):
		f.Severity = finding.SeverityLow
		f.Title = "Cleartext traffic permitted (default)"
		f.Description = fmt.Sprintf("android:usesCleartextTraffic is not set and defaults to true for "+
			"targetSdkVersion %d (< %d). %s", m.TargetSDK, APIPie, desc)
		f.Evidence = fmt.Sprintf("targetSdkVersion=%d", m.TargetSDK)
	default:
		return
	}
	c.add(f)
}

func domainList(ds []Domain) string {
	if len(ds) == 0 {
		return "(no domains listed)"
	}
	names := make([]string, len(ds))
	for i, d := range ds {
		names[i] = d.Name
		if d.IncludeSubdomains {
			names[i] += " (and subdomains)"
		}
	}
	return strings.Join(names, ", ")
}

// componentSeverity rates exposure by component type: services, receivers
// and providers expose functionality or data directly, activities expose UI.
func componentSeverity(kind string) finding.Severity {
	if kind == KindActivity || kind == KindActivityAlias {
		return finding.SeverityLow
	}
	return finding.SeverityMedium
}

// isExported returns whether a component is reachable by other apps, and
// whether that comes from a default rather than an explicit attribute.
func (c *checker) isExported(comp *Component) (exported, implicit bool) {
	switch {
	case comp.Exported != nil:
		return *comp.Exported, false
	case comp.Kind == KindProvider:
		return c.m.MinSDK <= APIJellyBeanMR1 || c.m.TargetSDK <= APIJellyBeanMR1, true
	default:
		return len(comp.IntentFilters) > 0, true
	}
}

// weakPermission returns the protection level name if perm is declared by
// this app with a level any app can obtain, or "".
func (c *checker) weakPermission(perm string) string {
	p, ok := c.m.Permissions[perm]
	if !ok {
		return "" // declared elsewhere (system or another app): assume it is meaningful
	}
	switch p.ProtectionLevel {
	case ProtectionNormal:
		return "normal"
	case ProtectionDangerous:
		return "dangerous"
	}
	return ""
}

func (c *checker) exported() {
	app := &c.m.Application
	for i := range app.Components {
		comp := &app.Components[i]
		exported, implicit := c.isExported(comp)
		if !exported || comp.IsLauncher() {
			continue
		}

		var problems []string
		check := func(side, perm string) {
			switch level := c.weakPermission(perm); {
			case perm == "":
				problems = append(problems, side+"no permission")
			case level != "":
				problems = append(problems, fmt.Sprintf("%sonly the %s-level permission %s, which any app can obtain", side, level, perm))
			}
		}
		perm := comp.Permission
		if perm == "" {
			perm = app.Permission
		}
		if comp.Kind == KindProvider {
			read, write := comp.ReadPermission, comp.WritePermission
			if read == "" {
				read = perm
			}
			if write == "" {
				write = perm
			}
			check("read access requires ", read)
			check("write access requires ", write)
		} else {
			check("it requires ", perm)
		}
		if len(problems) == 0 {
			continue
		}

		how, evidence := `explicitly exported`, `android:exported="true"`
		switch {
		case implicit && comp.Kind == KindProvider:
			how = fmt.Sprintf("exported by default (minSdkVersion %d / targetSdkVersion %d <= %d)", c.m.MinSDK, c.m.TargetSDK, APIJellyBeanMR1)
			evidence = "android:exported not set"
		case implicit:
			how = "exported by default because it declares intent filters"
			evidence = "android:exported not set; has intent filters"
			if c.m.TargetSDK >= APIS {
				how += fmt.Sprintf(" (targetSdkVersion %d requires android:exported to be explicit; Android 12+ refuses to install the app, older versions export it)", c.m.TargetSDK)
			}
		}
		c.add(finding.Finding{
			RuleID:   RuleExported,
			Severity: componentSeverity(comp.Kind),
			Title:    fmt.Sprintf("Exported %s not protected by a permission", comp.Kind),
			Description: fmt.Sprintf("The %s %s is %s and %s. Any app on the device can invoke it.",
				comp.Kind, comp.Name, how, strings.Join(problems, "; ")),
			Location:   finding.Location{Detail: lineDetail(comp.Kind+" "+comp.Name, comp.Line)},
			Evidence:   evidence,
			CWE:        []string{"CWE-926"},
			References: []string{docsBase + "guide/topics/manifest/" + elementDoc(comp.Kind) + "#exported"},
		})
	}
}

func elementDoc(kind string) string {
	if kind == KindActivityAlias {
		return "activity-alias-element"
	}
	return kind + "-element"
}

func (c *checker) minSDK() {
	if c.m.MinSDK >= APINougat {
		return
	}
	c.add(finding.Finding{
		RuleID:   RuleMinSDK,
		Severity: finding.SeverityLow,
		Title:    fmt.Sprintf("Supports Android versions older than 7.0 (minSdkVersion %d)", c.m.MinSDK),
		Description: fmt.Sprintf("The app can be installed on Android versions below API %d, which no longer receive "+
			"security updates. On them, user-installed CAs are trusted and network security configuration "+
			"files are ignored, so several platform protections do not apply.", APINougat),
		Location:   finding.Location{Detail: "uses-sdk"},
		Evidence:   fmt.Sprintf("minSdkVersion=%d", c.m.MinSDK),
		References: []string{docsBase + "guide/topics/manifest/uses-sdk-element"},
	})
}

func (c *checker) userCAs() {
	m := c.m
	refs := []string{docsBase + "privacy-and-security/security-config#TrustingAdditionalCas"}
	const desc = "Any CA the user (or malware, or an MDM profile) installs can intercept the app's TLS traffic."

	pinsNote := func(override bool) string {
		if override {
			return " overridePins=\"true\" also lets those CAs bypass certificate pinning."
		}
		return ""
	}

	if c.nscDeclared && c.nsc == nil {
		return
	}
	var base *DomainConfig
	if c.nsc != nil {
		base = c.nsc.Base
	}
	if base != nil && base.TrustAnchors != nil {
		if trusts, override := base.TrustsUser(); trusts {
			c.add(finding.Finding{
				RuleID:      RuleUserCA,
				Severity:    finding.SeverityHigh,
				Title:       "User-installed CAs trusted for all connections",
				Description: "The network security configuration trusts user certificates in base-config. " + desc + pinsNote(override),
				Location:    finding.Location{Path: c.nscPath, Detail: lineDetail("base-config", base.Line)},
				Evidence:    `<certificates src="user"/>`,
				CWE:         []string{"CWE-295"},
				References:  refs,
			})
		}
	} else if defaultTrustsUser(m.TargetSDK) {
		c.add(finding.Finding{
			RuleID:   RuleUserCA,
			Severity: finding.SeverityMedium,
			Title:    "User-installed CAs trusted by default",
			Description: fmt.Sprintf("targetSdkVersion %d (< %d) trusts user certificates unless a network security "+
				"configuration says otherwise. %s", m.TargetSDK, APINougat, desc),
			Location:   finding.Location{Detail: "uses-sdk"},
			Evidence:   fmt.Sprintf("targetSdkVersion=%d", m.TargetSDK),
			CWE:        []string{"CWE-295"},
			References: refs,
		})
	}

	if c.nsc == nil {
		return
	}
	for _, d := range c.nsc.Domains {
		if trusts, override := d.TrustsUser(); trusts {
			c.add(finding.Finding{
				RuleID:      RuleUserCA,
				Severity:    finding.SeverityMedium,
				Title:       "User-installed CAs trusted for some domains",
				Description: "The network security configuration trusts user certificates for: " + domainList(d.Domains) + ". " + desc + pinsNote(override),
				Location:    finding.Location{Path: c.nscPath, Detail: lineDetail("domain-config", d.Line)},
				Evidence:    `<certificates src="user"/>`,
				CWE:         []string{"CWE-295"},
				References:  refs,
			})
		}
	}
	if d := c.nsc.DebugOverrides; d != nil && m.Application.Debuggable != nil && *m.Application.Debuggable {
		if trusts, override := d.TrustsUser(); trusts {
			c.add(finding.Finding{
				RuleID:   RuleUserCA,
				Severity: finding.SeverityMedium,
				Title:    "User-installed CAs trusted in a debuggable build",
				Description: "debug-overrides trusts user certificates, and they apply because the app is debuggable. " +
					desc + pinsNote(override),
				Location:   finding.Location{Path: c.nscPath, Detail: lineDetail("debug-overrides", d.Line)},
				Evidence:   `<debug-overrides><trust-anchors><certificates src="user"/>`,
				CWE:        []string{"CWE-295"},
				References: refs,
			})
		}
	}
}
