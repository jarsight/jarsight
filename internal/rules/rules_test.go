package rules_test

import (
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/cleartext"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/framework"
	"github.com/jarsight/jarsight/internal/hardening"
	"github.com/jarsight/jarsight/internal/manifest"
	"github.com/jarsight/jarsight/internal/rules"
	"github.com/jarsight/jarsight/internal/secrets"
	"github.com/jarsight/jarsight/internal/signing"
)

func TestCatalog(t *testing.T) {
	if err := rules.Validate(); err != nil {
		t.Fatal(err)
	}
	// Every rule an analyzer declares is documented.
	for _, id := range []string{
		manifest.RuleDebuggable, manifest.RuleAllowBackup, manifest.RuleCleartext, manifest.RuleExported,
		manifest.RuleMinSDK, manifest.RuleUserCA, manifest.RuleTestOnly, manifest.RuleTaskHijack,
		manifest.RuleLegacyStore, manifest.RuleWebLinks,
		signing.RuleDebugCertificate, signing.RuleV1Only, signing.RuleWeakKey, signing.RuleWeakDigest, signing.RuleExpired,
		framework.RuleNavigationAnySite, framework.RuleAccessAnyOrigin, framework.RuleIntentAnyURL,
		framework.RuleInsecureFileMode, framework.RuleNavigationHTTP,
		hardening.RuleExecStack, hardening.RuleWXSegment, hardening.RuleTextRel, hardening.RuleNoRELRO, hardening.RuleNoCanary,
		cleartext.Rule,
	} {
		if _, ok := rules.Lookup(id); !ok {
			t.Errorf("rule %s is not documented", id)
		}
	}
	for _, s := range secrets.Rules() {
		if r, ok := rules.Lookup(s.ID); !ok || r.Levels[0].Severity != s.Severity {
			t.Errorf("secret rule %s: documented as %+v", s.ID, r)
		}
	}
}

func TestLookup(t *testing.T) {
	tests := map[string]string{
		"JRS-MANIFEST-001":             "https://jarsight.dev/docs/rules/#JRS-MANIFEST-001",
		"JRS-TRACKER-27":               "https://jarsight.dev/docs/rules/#JRS-TRACKER",
		"JRS-SECRET-GL-GITLAB-PAT":     "https://jarsight.dev/docs/rules/#JRS-SECRET-GL-GITLAB-PAT",
		"JRS-SECRET-AWS-ACCESS-KEY-ID": "https://jarsight.dev/docs/rules/#JRS-SECRET-AWS-ACCESS-KEY-ID",
		"JRS-TRACKER-":                 "",
		"JRS-TRACKER-x1":               "",
		"JRS-UNKNOWN-001":              "",
		"CVE-2021-0341":                "",
		"GHSA-3cqm-mf7h-prrj":          "",
	}
	for id, want := range tests {
		if got := rules.DocURL(id); got != want {
			t.Errorf("DocURL(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestCheck(t *testing.T) {
	tests := []struct {
		f       finding.Finding
		wantErr string
	}{
		{finding.Finding{RuleID: "JRS-MANIFEST-001", Severity: finding.SeverityHigh}, ""},
		{finding.Finding{RuleID: "JRS-MANIFEST-002", Severity: finding.SeverityLow}, ""},
		{finding.Finding{RuleID: "JRS-MANIFEST-001", Severity: finding.SeverityLow}, "does not list"},
		{finding.Finding{RuleID: "JRS-NEW-001", Severity: finding.SeverityLow}, "not documented"},
		{finding.Finding{RuleID: "JRS-TRACKER-12", Severity: finding.SeverityLow}, ""},
		{finding.Finding{RuleID: "CVE-2021-0341", Severity: finding.SeverityCritical}, ""},
	}
	for _, tt := range tests {
		err := rules.Check(&tt.f)
		if (err == nil) != (tt.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
			t.Errorf("Check(%s, %s) = %v, want %q", tt.f.RuleID, tt.f.Severity, err, tt.wantErr)
		}
	}
}

func TestMAS(t *testing.T) {
	tests := []struct {
		name string
		f    finding.Finding
		want []string
	}{
		{"manifest rule", finding.Finding{RuleID: manifest.RuleDebuggable, Category: finding.CategoryManifest},
			[]string{"MASVS-RESILIENCE-4", "MASWE-0063", "MASTG-TEST-0226"}},
		{"tracker", finding.Finding{RuleID: "JRS-TRACKER-42", Category: finding.CategoryTracker},
			[]string{"MASVS-PRIVACY-3", "MASWE-0073"}},
		{"secret", finding.Finding{RuleID: "JRS-SECRET-AWS-ACCESS-KEY-ID", Category: finding.CategorySecret},
			[]string{"MASVS-STORAGE-1", "MASWE-0004"}},
		{"private key", finding.Finding{RuleID: "JRS-SECRET-PRIVATE-KEY", Category: finding.CategorySecret},
			[]string{"MASVS-STORAGE-1", "MASVS-CRYPTO-2", "MASWE-0004", "MASWE-0003", "MASTG-TEST-0212"}},
		{"advisory", finding.Finding{RuleID: "GHSA-xxxx-xxxx-xxxx", Category: finding.CategoryVulnerability},
			[]string{"MASVS-CODE-3", "MASWE-0044", "MASTG-TEST-0274"}},
		{"unknown rule", finding.Finding{RuleID: "JRS-NOPE-001", Category: finding.CategoryManifest}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := rules.MAS(&tt.f)
			if got := m.IDs(); strings.Join(got, " ") != strings.Join(tt.want, " ") {
				t.Errorf("MAS = %v, want %v", got, tt.want)
			}
			if m != nil {
				// The finding gets its own copy of the catalog's slices.
				m.MASVS[0] = "changed"
				if again := rules.MAS(&tt.f); again.MASVS[0] == "changed" {
					t.Error("MAS shares its slices with the catalog")
				}
			}
		})
	}
}

func TestMASURL(t *testing.T) {
	tests := []struct{ id, want string }{
		{"MASVS-NETWORK-1", "https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/"},
		{"MASWE-0026", "https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0026/"},
		{"MASTG-TEST-0235", "https://mas.owasp.org/MASTG/tests/android/MASVS-NETWORK/MASTG-TEST-0235/"},
		{"MASVS-NETWORK-9", ""},
		{"MASWE-9999", ""},
	}
	for _, tt := range tests {
		if got := rules.MASURL(tt.id); got != tt.want {
			t.Errorf("MASURL(%q) = %q, want %q", tt.id, got, tt.want)
		}
	}
}
