package rules

import (
	"fmt"
	"strings"

	"github.com/jarsight/jarsight/internal/finding"
)

// OWASP Mobile Application Security (MAS) identifiers. Each finding is
// mapped to the MASVS controls it fails, the MASWE weaknesses it is an
// instance of and, when one matches what Jarsight checks, the MASTG test
// that covers it, so that reports can be used in MASVS audits.
//
// Only identifiers are kept here, with the MASVS group each belongs to
// (needed for the links): the MAS documents themselves are CC BY-SA 4.0
// and are linked, not copied. The mappings follow the MASWE and MASTG
// sources (github.com/OWASP/maswe, github.com/OWASP/mastg): the MASWE
// "android-risks" mappings and the weakness each MASTG test checks.
// Checked against both on 2026-12-07.
const masBase = "https://mas.owasp.org/"

// masvsControls are the MASVS v2 controls.
var masvsControls = map[string]bool{
	"MASVS-STORAGE-1": true, "MASVS-STORAGE-2": true,
	"MASVS-CRYPTO-1": true, "MASVS-CRYPTO-2": true,
	"MASVS-AUTH-1": true, "MASVS-AUTH-2": true, "MASVS-AUTH-3": true,
	"MASVS-NETWORK-1": true, "MASVS-NETWORK-2": true,
	"MASVS-PLATFORM-1": true, "MASVS-PLATFORM-2": true, "MASVS-PLATFORM-3": true,
	"MASVS-CODE-1": true, "MASVS-CODE-2": true, "MASVS-CODE-3": true, "MASVS-CODE-4": true,
	"MASVS-RESILIENCE-1": true, "MASVS-RESILIENCE-2": true, "MASVS-RESILIENCE-3": true, "MASVS-RESILIENCE-4": true,
	"MASVS-PRIVACY-1": true, "MASVS-PRIVACY-2": true, "MASVS-PRIVACY-3": true, "MASVS-PRIVACY-4": true,
}

// masweGroups gives the MASVS group of the MASWE weaknesses Jarsight
// reports.
var masweGroups = map[string]string{
	"MASWE-0002": "MASVS-STORAGE",
	"MASWE-0003": "MASVS-STORAGE",
	"MASWE-0004": "MASVS-STORAGE",
	"MASWE-0006": "MASVS-STORAGE",
	"MASWE-0018": "MASVS-AUTH",
	"MASWE-0026": "MASVS-NETWORK",
	"MASWE-0027": "MASVS-NETWORK",
	"MASWE-0029": "MASVS-PLATFORM",
	"MASWE-0034": "MASVS-PLATFORM",
	"MASWE-0035": "MASVS-PLATFORM",
	"MASWE-0041": "MASVS-CODE",
	"MASWE-0044": "MASVS-CODE",
	"MASWE-0045": "MASVS-CODE",
	"MASWE-0056": "MASVS-RESILIENCE",
	"MASWE-0061": "MASVS-RESILIENCE",
	"MASWE-0063": "MASVS-RESILIENCE",
	"MASWE-0073": "MASVS-PRIVACY",
}

// mastgTests gives the MASVS group of the Android MASTG tests whose
// checks Jarsight automates.
var mastgTests = map[string]string{
	"MASTG-TEST-0212": "MASVS-CRYPTO",
	"MASTG-TEST-0223": "MASVS-CODE",
	"MASTG-TEST-0224": "MASVS-RESILIENCE",
	"MASTG-TEST-0225": "MASVS-RESILIENCE",
	"MASTG-TEST-0226": "MASVS-RESILIENCE",
	"MASTG-TEST-0233": "MASVS-NETWORK",
	"MASTG-TEST-0235": "MASVS-NETWORK",
	"MASTG-TEST-0252": "MASVS-PLATFORM",
	"MASTG-TEST-0262": "MASVS-STORAGE",
	"MASTG-TEST-0274": "MASVS-CODE",
	"MASTG-TEST-0285": "MASVS-NETWORK",
	"MASTG-TEST-0286": "MASVS-NETWORK",
	"MASTG-TEST-0364": "MASVS-PLATFORM",
	"MASTG-TEST-0365": "MASVS-PLATFORM",
	"MASTG-TEST-0366": "MASVS-PLATFORM",
	"MASTG-TEST-0393": "MASVS-PLATFORM",
}

// vulnerabilityMAS is the mapping of findings of advisories (OSV.dev,
// Retire.js): a dependency with a known vulnerability.
var vulnerabilityMAS = finding.MAS{
	MASVS: []string{"MASVS-CODE-3"},
	MASWE: []string{"MASWE-0044"},
	MASTG: []string{"MASTG-TEST-0274"},
}

// MAS returns the OWASP MAS identifiers of a finding, nil if it has none.
func MAS(f *finding.Finding) *finding.MAS {
	if f.Category == finding.CategoryVulnerability {
		m := vulnerabilityMAS.Clone()
		return &m
	}
	r, ok := Lookup(f.RuleID)
	if !ok || len(r.MAS.MASVS) == 0 {
		return nil
	}
	m := r.MAS.Clone()
	return &m
}

// MASURL returns the page of a MASVS control, MASWE weakness or MASTG
// test on mas.owasp.org, "" for an unknown ID.
func MASURL(id string) string {
	switch {
	case masvsControls[id]:
		return masBase + "MASVS/controls/" + id + "/"
	case masweGroups[id] != "":
		return masBase + "MASWE/" + masweGroups[id] + "/" + id + "/"
	case mastgTests[id] != "":
		return masBase + "MASTG/tests/android/" + mastgTests[id] + "/" + id + "/"
	}
	return ""
}

// validateMAS checks that a rule maps to at least one MASVS control and
// that every ID is known, so that its link works.
func validateMAS(r *Rule) error {
	if len(r.MAS.MASVS) == 0 {
		return fmt.Errorf("rule %s has no MASVS control", r.ID)
	}
	for _, ids := range [][]string{r.MAS.MASVS, r.MAS.MASWE, r.MAS.MASTG} {
		for _, id := range ids {
			if MASURL(id) == "" {
				return fmt.Errorf("rule %s: unknown OWASP MAS ID %s", r.ID, id)
			}
		}
	}
	return nil
}

// mas builds a mapping from space-separated MASVS, MASWE and MASTG IDs.
func mas(masvs, maswe, mastg string) finding.MAS {
	return finding.MAS{MASVS: strings.Fields(masvs), MASWE: strings.Fields(maswe), MASTG: strings.Fields(mastg)}
}
