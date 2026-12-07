package report

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jarsight/jarsight/internal/finding"
)

// maxTableWarnings caps the warnings listed in the table; the JSON report
// has all of them.
const maxTableWarnings = 20

var severityColor = map[finding.Severity]string{
	finding.SeverityCritical: "\x1b[1;31m", // bold red
	finding.SeverityHigh:     "\x1b[31m",   // red
	finding.SeverityMedium:   "\x1b[33m",   // yellow
	finding.SeverityLow:      "\x1b[36m",   // cyan
	finding.SeverityUnknown:  "\x1b[2m",    // dim
}

const (
	colorReset = "\x1b[0m"
	colorBold  = "\x1b[1m"
)

// tableWriter accumulates the first write error so that rendering code
// does not have to check every call.
type tableWriter struct {
	w     io.Writer
	err   error
	color bool
}

func (t *tableWriter) printf(format string, args ...any) {
	if t.err == nil {
		_, t.err = fmt.Fprintf(t.w, format, args...)
	}
}

func (t *tableWriter) style(code, s string) string {
	if !t.color {
		return s
	}
	return code + s + colorReset
}

func writeTable(w io.Writer, res *finding.Result, opts Options) error {
	t := &tableWriter{w: w, color: opts.Color}
	writeTarget(t, &res.Target)
	writeFindings(t, res, opts.MinSeverity)
	if opts.ListComponents {
		writeComponents(t, res.Components)
	} else {
		t.printf("\n%s (list them with --list-components)\n", t.style(colorBold, fmt.Sprintf("Components: %d", len(res.Components))))
	}
	switch {
	case len(res.Warnings) == 0:
	case opts.ShowWarnings:
		writeWarnings(t, res.Warnings)
	default:
		t.printf("%s (show them with --show-warnings)\n", t.style(colorBold, fmt.Sprintf("Warnings: %d", len(res.Warnings))))
	}
	if len(res.Notices) > 0 {
		t.printf("\n")
		for _, n := range res.Notices {
			t.printf("%s\n", t.style("\x1b[2m", clean(n)))
		}
	}
	return t.err
}

func writeTarget(t *tableWriter, tg *finding.Target) {
	t.printf("%s\n", t.style(colorBold, clean(tg.Path)))
	if tg.PackageName != "" {
		var parts []string
		pkg := clean(tg.PackageName)
		if tg.VersionName != "" {
			pkg += " " + clean(tg.VersionName)
		}
		if tg.VersionCode != "" {
			pkg += " (versionCode " + clean(tg.VersionCode) + ")"
		}
		parts = append(parts, pkg)
		if tg.MinSDK > 0 {
			parts = append(parts, fmt.Sprintf("minSdk %d", tg.MinSDK))
		}
		if tg.TargetSDK > 0 {
			parts = append(parts, fmt.Sprintf("targetSdk %d", tg.TargetSDK))
		}
		t.printf("Package: %s\n", strings.Join(parts, " · "))
	}
	if len(tg.Splits) > 0 {
		names := make([]string, len(tg.Splits))
		for i, n := range tg.Splits {
			names[i] = clean(n)
		}
		t.printf("Splits: %d (%s)\n", len(names), strings.Join(names, ", "))
	}
	if tg.Format == finding.FormatAAB {
		line := "Format: Android App Bundle (AAB)"
		if len(tg.Modules) > 0 {
			names := make([]string, len(tg.Modules))
			for i, n := range tg.Modules {
				names[i] = clean(n)
			}
			line += fmt.Sprintf("; other modules: %s", strings.Join(names, ", "))
		}
		t.printf("%s\n", line)
	}
	if m := tg.Mapping; m != nil {
		state := "verified: same R8 build"
		if !m.Verified {
			state = "not verified (see warnings)"
		}
		t.printf("Mapping: %s, %d renamed classes, %s\n", clean(m.Path), m.Renamed, state)
	}
	if len(tg.Frameworks) > 0 {
		names := make([]string, len(tg.Frameworks))
		for i, f := range tg.Frameworks {
			names[i] = clean(f.Name)
		}
		t.printf("Frameworks: %s\n", strings.Join(names, ", "))
	}
	if len(tg.Permissions) > 0 {
		var dangerous, special []string
		for _, p := range tg.Permissions {
			name := clean(strings.TrimPrefix(p.Name, "android.permission."))
			switch p.Protection {
			case finding.PermissionDangerous:
				dangerous = append(dangerous, name)
			case finding.PermissionSpecial:
				special = append(special, name)
			}
		}
		line := fmt.Sprintf("Permissions: %d requested", len(tg.Permissions))
		if len(dangerous) > 0 {
			line += fmt.Sprintf("; dangerous: %s", strings.Join(dangerous, ", "))
		}
		if len(special) > 0 {
			line += fmt.Sprintf("; special: %s", strings.Join(special, ", "))
		}
		t.printf("%s\n", line)
	}
	if s := tg.Signing; s != nil {
		if tg.Format == finding.FormatAAB {
			t.printf("Signed: %s (upload key; Google Play signs the APKs it delivers)\n", strings.Join(s.Schemes, ", "))
		} else {
			t.printf("Signed: %s\n", strings.Join(s.Schemes, ", "))
		}
		for _, c := range s.Certificates {
			key := c.KeyAlgorithm
			if c.KeyBits > 0 {
				key += fmt.Sprintf(" %d", c.KeyBits)
			}
			t.printf("  Signer: %s (%s, valid until %s)\n", clean(c.Subject), key, c.NotAfter.Format(time.DateOnly))
			t.printf("  Signer SHA-256: %s\n", c.SHA256)
		}
	}
	t.printf("SHA-256: %s (%d bytes)\n", tg.SHA256, tg.Size)
}

func writeFindings(t *tableWriter, res *finding.Result, minSeverity finding.Severity) {
	shown := res.Filter(minSeverity)
	counts := map[finding.Severity]int{}
	for _, f := range shown {
		counts[f.Severity]++
	}
	var summary []string
	for _, s := range finding.AllSeverities() {
		if s >= minSeverity {
			summary = append(summary, fmt.Sprintf("%s: %d", s, counts[s]))
		}
	}
	// AllSeverities goes from least to most severe; show the worst first.
	for i, j := 0, len(summary)-1; i < j; i, j = i+1, j-1 {
		summary[i], summary[j] = summary[j], summary[i]
	}
	t.printf("\n%s (%s)\n", t.style(colorBold, fmt.Sprintf("Findings: %d", len(shown))), strings.Join(summary, ", "))
	if hidden := len(res.Findings) - len(shown); hidden > 0 {
		t.printf("%d findings below %s not shown\n", hidden, minSeverity)
	}

	const indent = "            "
	for _, f := range shown {
		sev := fmt.Sprintf("%-10s", f.Severity)
		t.printf("\n%s  %s  %s\n", t.style(severityColor[f.Severity], sev), clean(f.Title), t.style("\x1b[2m", f.RuleID))
		loc := clean(f.Location.Path)
		if f.Location.Detail != "" {
			loc += " › " + clean(f.Location.Detail)
		}
		t.printf("%s%s\n", indent, loc)
		if f.Evidence != "" {
			t.printf("%s%s\n", indent, clean(f.Evidence))
		}
		if f.MAS != nil {
			t.printf("%s%s\n", indent, t.style("\x1b[2m", "OWASP MAS: "+strings.Join(f.MAS.IDs(), ", ")))
		}
		if f.Help != "" {
			t.printf("%s%s\n", indent, t.style("\x1b[2m", "How to fix: "+clean(f.Help)))
		}
	}
}

func writeComponents(t *tableWriter, comps []finding.Component) {
	t.printf("\n%s\n", t.style(colorBold, fmt.Sprintf("Components: %d", len(comps))))
	if len(comps) == 0 {
		return
	}
	tw := tabwriter.NewWriter(t.w, 0, 0, 2, ' ', 0)
	inner := &tableWriter{w: tw}
	inner.printf("NAME\tVERSION\tTYPE\tDETECTED IN\n")
	for _, c := range comps {
		name := c.Name
		if c.Group != "" {
			name = c.Group + ":" + c.Name
		}
		version := c.Version
		if version == "" {
			version = "-"
		}
		var where string
		if len(c.Evidence) > 0 {
			e := c.Evidence[0]
			where = fmt.Sprintf("%s (%s, %s)", clean(e.Path), e.Method, e.Confidence)
			if len(c.Evidence) > 1 {
				where += fmt.Sprintf(" +%d", len(c.Evidence)-1)
			}
		}
		inner.printf("%s\t%s\t%s\t%s\n", clean(name), clean(version), c.Type, where)
	}
	if inner.err == nil {
		inner.err = tw.Flush()
	}
	if t.err == nil {
		t.err = inner.err
	}
}

func writeWarnings(t *tableWriter, ws []finding.Warning) {
	if len(ws) == 0 {
		return
	}
	t.printf("\n%s\n", t.style(colorBold, fmt.Sprintf("Warnings: %d", len(ws))))
	for i, w := range ws {
		if i == maxTableWarnings {
			t.printf("  … %d more (see --format json)\n", len(ws)-maxTableWarnings)
			break
		}
		if w.Path != "" {
			t.printf("  %s: %s\n", clean(w.Path), clean(w.Message))
		} else {
			t.printf("  %s\n", clean(w.Message))
		}
	}
}
