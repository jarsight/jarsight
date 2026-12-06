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
