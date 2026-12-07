// Package rules is the catalog of Jarsight's checks: for each rule, the
// severities it can report and when, what it detects, why it matters and
// how to fix it. The documentation at https://jarsight.dev/docs/ is
// generated from it (tools/gen-docs), reports link each finding to it,
// and tests check that analyzers only report the severities listed here.
//
// Text fields are plain text in which `backquotes` mark code; paragraphs
// are separated by blank lines.
package rules

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/secrets"
)

// DocsURL is the page that documents every rule; each rule has an anchor
// named after its ID.
const DocsURL = "https://jarsight.dev/docs/rules/"

// Level is a severity a rule reports, and in which case.
type Level struct {
	Severity finding.Severity
	// When describes the case; empty if the rule always reports it.
	When string
}

// Rule documents a check.
type Rule struct {
	// ID is the rule ID of its findings. For rules whose IDs carry a
	// number (trackers), it is the prefix, e.g. "JRS-TRACKER".
	ID       string
	Category finding.Category
	Title    string
	Levels   []Level
	Detects  string
	Risk     string
	Fix      string
	// References are the official documents about the issue.
	References []string
	CWE        []string
	// MAS maps the rule to the OWASP Mobile Application Security
	// standard: at least one MASVS control (see mas.go).
	MAS finding.MAS
	// Imported is set for rules imported from gitleaks.
	Imported bool
}

// Section groups the rules of a category in the documentation.
type Section struct {
	ID    string // anchor
	Title string
	Intro string
	Rules []Rule
}

// trackerPrefix is the ID prefix of tracker findings ("JRS-TRACKER-42").
const trackerPrefix = "JRS-TRACKER"

var catalog = sync.OnceValue(func() []Section {
	sections := slices.Clone(builtin)
	own, imported := secretRules()
	sections = append(sections,
		Section{ID: "secrets", Title: "Secrets", Intro: secretsIntro, Rules: own},
		Section{ID: "secrets-gitleaks", Title: "Secrets from gitleaks", Intro: gitleaksIntro, Rules: imported},
		trackerSection,
	)
	return sections
})

// Sections returns the documented rules, by category, in the order of the
// documentation.
func Sections() []Section { return catalog() }

var index = sync.OnceValue(func() map[string]*Rule {
	m := map[string]*Rule{}
	for _, s := range catalog() {
		for i := range s.Rules {
			m[s.Rules[i].ID] = &s.Rules[i]
		}
	}
	return m
})

// Lookup returns the rule of a finding's rule ID ("JRS-TRACKER-42" gives
// the tracker rule), or false for IDs that are not Jarsight rules
// (CVE, GHSA and other advisories).
func Lookup(id string) (*Rule, bool) {
	if r, ok := index()[id]; ok {
		return r, true
	}
	if rest, ok := strings.CutPrefix(id, trackerPrefix+"-"); ok && rest != "" && strings.Trim(rest, "0123456789") == "" {
		r := index()[trackerPrefix]
		return r, true
	}
	return nil, false
}

// DocURL returns the documentation of a rule ID, or "" for IDs that are
// not Jarsight rules.
func DocURL(id string) string {
	r, ok := Lookup(id)
	if !ok {
		return ""
	}
	return DocsURL + "#" + r.ID
}

// Check reports whether a finding of a Jarsight rule is documented, with
// one of the severities its rule lists. Findings of advisories (CVE, GHSA)
// are not checked.
func Check(f *finding.Finding) error {
	if !strings.HasPrefix(f.RuleID, "JRS-") {
		return nil
	}
	r, ok := Lookup(f.RuleID)
	if !ok {
		return fmt.Errorf("rule %s is not documented in internal/rules", f.RuleID)
	}
	for _, l := range r.Levels {
		if l.Severity == f.Severity {
			return nil
		}
	}
	return fmt.Errorf("rule %s reports %s, which internal/rules does not list for it", f.RuleID, f.Severity)
}

// validate checks the catalog itself.
func validate(sections []Section) error {
	seen := map[string]bool{}
	for _, s := range sections {
		if s.ID == "" || s.Title == "" || len(s.Rules) == 0 {
			return fmt.Errorf("section %q is incomplete", s.Title)
		}
		for _, r := range s.Rules {
			switch {
			case seen[r.ID]:
				return fmt.Errorf("rule %s is listed twice", r.ID)
			case !strings.HasPrefix(r.ID, "JRS-"):
				return fmt.Errorf("rule %s does not start with JRS-", r.ID)
			case r.Title == "" || r.Detects == "" || r.Fix == "":
				return fmt.Errorf("rule %s needs a title, what it detects and how to fix it", r.ID)
			case len(r.Levels) == 0:
				return fmt.Errorf("rule %s has no severity", r.ID)
			case len(r.Levels) > 1 && slices.ContainsFunc(r.Levels, func(l Level) bool { return l.When == "" }):
				return fmt.Errorf("rule %s has several severities: each needs a case", r.ID)
			}
			if strings.Count(r.Detects+r.Risk+r.Fix, "`")%2 != 0 {
				return errors.New("rule " + r.ID + ": unbalanced backquote")
			}
			if err := validateMAS(&r); err != nil {
				return err
			}
			seen[r.ID] = true
		}
	}
	return nil
}

func secretRules() (own, imported []Rule) {
	for _, s := range secrets.Rules() {
		r := Rule{
			ID: s.ID, Category: finding.CategorySecret, Title: s.Title,
			Levels:     []Level{{Severity: s.Severity}},
			Detects:    s.Description,
			Fix:        secretFix,
			References: s.References, CWE: s.CWE, Imported: s.Imported,
			MAS: secretMAS,
		}
		if s.ID == "JRS-SECRET-PRIVATE-KEY" {
			r.MAS = privateKeyMAS
		}
		if s.Severity <= finding.SeverityLow {
			r.Fix = publicKeyFix
		}
		if s.Imported {
			imported = append(imported, r)
		} else {
			own = append(own, r)
		}
	}
	return own, imported
}

// Hard-coded credentials are sensitive data in the app package; private
// keys are also cryptographic keys kept outside the platform keystore.
var (
	secretMAS = finding.MAS{
		MASVS: []string{"MASVS-STORAGE-1"},
		MASWE: []string{"MASWE-0004"},
	}
	privateKeyMAS = finding.MAS{
		MASVS: []string{"MASVS-STORAGE-1", "MASVS-CRYPTO-2"},
		MASWE: []string{"MASWE-0004", "MASWE-0003"},
		MASTG: []string{"MASTG-TEST-0212"},
	}
)

// Validate checks the catalog: unique IDs, and every rule with a title,
// what it detects, how to fix it and its severities.
func Validate() error { return validate(catalog()) }
