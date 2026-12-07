package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jarsight/jarsight/internal/finding"
)

func sample() *finding.Result {
	return &finding.Result{
		Target: finding.Target{Path: "app.apk", SHA256: strings.Repeat("ab", 32), Size: 1234,
			PackageName: "com.example", VersionName: "1.0", VersionCode: "3", MinSDK: 21, TargetSDK: 34,
			Frameworks: []finding.Framework{{Name: "Cordova", Evidence: "assets/www/cordova.js"}},
			Permissions: []finding.Permission{
				{Name: "android.permission.INTERNET"},
				{Name: "android.permission.CAMERA", Protection: finding.PermissionDangerous},
				{Name: "android.permission.SYSTEM_ALERT_WINDOW", Protection: finding.PermissionSpecial},
			},
			Splits: []string{"split_config.en.apk"},
			Signing: &finding.Signing{Schemes: []string{"v2", "v3"}, Certificates: []finding.Certificate{{
				Subject: "CN=Example", SHA256: strings.Repeat("cd", 32), KeyAlgorithm: "RSA", KeyBits: 2048,
				NotAfter: time.Date(2050, 1, 2, 0, 0, 0, 0, time.UTC), Schemes: []string{"v2", "v3"}}}}},
		Components: []finding.Component{
			{Type: finding.ComponentLibrary, Group: "com.squareup.okhttp3", Name: "okhttp", Version: "4.12.0",
				PURL:     "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0",
				Evidence: []finding.Evidence{{Method: "dex-string", Path: "classes.dex", Confidence: finding.ConfidenceMedium}}},
		},
		Findings: []finding.Finding{
			{RuleID: "JRS-A", Category: finding.CategorySecret, Severity: finding.SeverityHigh, Title: "Secret",
				Location: finding.Location{Path: "classes.dex"}, Evidence: "AKIA…WXYZ", Help: "https://jarsight.dev/docs/rules/#JRS-A",
				MAS: &finding.MAS{MASVS: []string{"MASVS-STORAGE-1"}, MASWE: []string{"MASWE-0004"}}},
			{RuleID: "JRS-B", Category: finding.CategoryTracker, Severity: finding.SeverityLow, Title: "Tracker: X",
				Location: finding.Location{Path: "classes.dex", Detail: "class x.Y"}},
		},
		Warnings: []finding.Warning{{Path: "classes2.dex", Message: "odd"}},
		Notices:  []string{"Credit: Exodus Privacy"},
	}
}

func TestTable(t *testing.T) {
	tests := []struct {
		name          string
		min           finding.Severity
		list          bool // --list-components and --show-warnings
		want, notWant []string
	}{
		{"all", finding.SeverityUnknown, true,
			[]string{"app.apk", "com.example 1.0 (versionCode 3) · minSdk 21 · targetSdk 34", "Splits: 1 (split_config.en.apk)", "Frameworks: Cordova", "Permissions: 3 requested; dangerous: CAMERA; special: SYSTEM_ALERT_WINDOW", "Signed: v2, v3",
				"Signer: CN=Example (RSA 2048, valid until 2050-01-02)", "Signer SHA-256: " + strings.Repeat("cd", 32), "Findings: 2",
				"HIGH: 1", "LOW: 1", "Secret", "AKIA…WXYZ", "OWASP MAS: MASVS-STORAGE-1, MASWE-0004", "How to fix: https://jarsight.dev/docs/rules/#JRS-A", "classes.dex › class x.Y", "JRS-B",
				"com.squareup.okhttp3:okhttp", "4.12.0", "classes.dex (dex-string, medium)",
				"Warnings: 1", "classes2.dex: odd", "Credit: Exodus Privacy"},
			[]string{"\x1b[", "not shown"}},
		{"threshold", finding.SeverityHigh, true,
			[]string{"Findings: 1", "CRITICAL: 0, HIGH: 1)", "1 findings below HIGH not shown", "okhttp"},
			[]string{"Tracker: X", "LOW:"}},
		{"counts only by default", finding.SeverityUnknown, false,
			[]string{"Findings: 2", "Components: 1 (list them with --list-components)",
				"Warnings: 1 (show them with --show-warnings)", "Credit: Exodus Privacy"},
			[]string{"NAME", "classes.dex (dex-string, medium)", "classes2.dex: odd"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b bytes.Buffer
			opts := Options{MinSeverity: tt.min, ListComponents: tt.list, ShowWarnings: tt.list}
			if err := Write(&b, FormatTable, sample(), opts); err != nil {
				t.Fatal(err)
			}
			out := b.String()
			for _, w := range tt.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q in:\n%s", w, out)
				}
			}
			for _, w := range tt.notWant {
				if strings.Contains(out, w) {
					t.Errorf("unexpected %q in:\n%s", w, out)
				}
			}
		})
	}
}

func TestTableColor(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, FormatTable, sample(), Options{Color: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "\x1b[31mHIGH") {
		t.Errorf("no color in:\n%q", b.String())
	}
}

func TestTableSanitizes(t *testing.T) {
	res := sample()
	res.Target.PackageName = "com.evil\x1b]0;pwned\x07"
	res.Findings[1].Location.Detail = "class a.\u202eb"
	res.Components[0].Version = "1.0\r\n9.9"
	res.Warnings[0].Message = "bad \xff byte"
	var b bytes.Buffer
	if err := Write(&b, FormatTable, res, Options{ListComponents: true, ShowWarnings: true}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, bad := range []string{"\x1b", "\a", "\u202e", "\r", "\xff"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q", bad)
		}
	}
	for _, want := range []string{`com.evil\u001b]0;pwned\u0007`, `a.\u202eb`, `1.0\u000d\u000a9.9`, `bad \xff byte`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing escaped %q in:\n%s", want, out)
		}
	}
}

func TestClean(t *testing.T) {
	tests := []struct{ in, want string }{
		{"plain ascii", "plain ascii"},
		{"ñandú 日本 🙂", "ñandú 日本 🙂"},
		{"tab\there", `tab\u0009here`},
		{"\x1b[2J", `\u001b[2J`},
		{"c1 \u0085", `c1 \u0085`},
		{"del\x7f", `del\u007f`},
		{"\u2066iso\u2069", `\u2066iso\u2069`},
		{"bad\xc3", `bad\xc3`},
	}
	for _, tt := range tests {
		if got := clean(tt.in); got != tt.want {
			t.Errorf("clean(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestJSON(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, FormatJSON, sample(), Options{MinSeverity: finding.SeverityHigh, ToolVersion: "0.1.0"}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		SchemaVersion int `json:"schemaVersion"`
		Tool          struct{ Name, Version string }
		Target        finding.Target
		Components    []finding.Component
		Findings      []finding.Finding
		Warnings      []finding.Warning
		Notices       []string
	}
	dec := json.NewDecoder(&b)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.SchemaVersion != SchemaVersion || got.Tool.Name != "jarsight" || got.Tool.Version != "0.1.0" ||
		got.Target.PackageName != "com.example" || len(got.Components) != 1 ||
		len(got.Findings) != 1 || got.Findings[0].Severity != finding.SeverityHigh ||
		got.Findings[0].MAS == nil || got.Findings[0].MAS.MASWE[0] != "MASWE-0004" ||
		len(got.Warnings) != 1 || len(got.Notices) != 1 {
		t.Errorf("report = %+v", got)
	}
}

func TestJSONEmptyLists(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, FormatJSON, &finding.Result{}, Options{}); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"components": []`, `"findings": []`, `"warnings": []`, `"notices": []`} {
		if !strings.Contains(b.String(), key) {
			t.Errorf("missing %s in %s", key, b.String())
		}
	}
}

func TestUnsupportedFormat(t *testing.T) {
	if !Supported(FormatSARIF) || !Supported(FormatCycloneDX) {
		t.Error("sarif or cyclonedx not supported")
	}
	if Supported("xml") {
		t.Error("xml reported as supported")
	}
	if err := Write(&bytes.Buffer{}, "xml", sample(), Options{}); err == nil {
		t.Error("no error for xml")
	}
}
