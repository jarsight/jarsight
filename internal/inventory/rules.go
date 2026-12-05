package inventory

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/jarsight/jarsight/data"
	"github.com/jarsight/jarsight/internal/finding"
)

// Rule sources.
const (
	sourceDEX    = "dex"
	sourceNative = "native"
)

type example struct {
	String  string `json:"string"`
	Version string `json:"version"`
}

// rule is a version-string rule from data/libraries.json.
type rule struct {
	ID              string             `json:"id"`
	Source          string             `json:"source"`
	Group           string             `json:"group"`
	Name            string             `json:"name"`
	CPE             string             `json:"cpe"`
	Anchor          string             `json:"anchor"`
	Pattern         string             `json:"pattern"`
	Requires        []string           `json:"requires"`
	Unique          bool               `json:"unique"`
	Confidence      finding.Confidence `json:"confidence"`
	Note            string             `json:"note"`
	Verified        string             `json:"verified"`
	Examples        []example          `json:"examples"`
	Counterexamples []string           `json:"counterexamples"`

	re       *regexp.Regexp
	vIdx     int
	anchorB  []byte
	requireB [][]byte
}

// match returns the version s carries according to the rule, if any.
func (r *rule) match(s []byte) (string, bool) {
	if !bytes.Contains(s, r.anchorB) {
		return "", false
	}
	m := r.re.FindSubmatch(s)
	if m == nil {
		return "", false
	}
	v := string(m[r.vIdx])
	return v, validVersion(v)
}

type ruleFile struct {
	Schema int     `json:"schema"`
	About  string  `json:"about"`
	Rules  []*rule `json:"rules"`
}

// ruleSet holds the compiled rules by source.
type ruleSet struct {
	dex, native []*rule
}

// loadRules parses and validates a rules file. Validation is strict so
// that a broken contribution fails the test suite, not a scan.
func loadRules(b []byte) (*ruleSet, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var f ruleFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("decode rules: %w", err)
	}
	if f.Schema != 1 {
		return nil, fmt.Errorf("unsupported rules schema %d", f.Schema)
	}
	set := &ruleSet{}
	seen := map[string]bool{}
	for i, r := range f.Rules {
		if err := r.compile(); err != nil {
			return nil, fmt.Errorf("rule %d (%q): %w", i, r.ID, err)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("rule %q: duplicate id", r.ID)
		}
		seen[r.ID] = true
		if r.Source == sourceDEX {
			set.dex = append(set.dex, r)
		} else {
			set.native = append(set.native, r)
		}
	}
	return set, nil
}

func (r *rule) compile() error {
	switch {
	case r.ID == "":
		return errors.New("missing id")
	case r.Source != sourceDEX && r.Source != sourceNative:
		return fmt.Errorf("source must be %q or %q", sourceDEX, sourceNative)
	case r.Name == "":
		return errors.New("missing name")
	case r.Source == sourceDEX && r.Group == "":
		return errors.New("dex rules need a Maven group")
	case r.Anchor == "":
		return errors.New("missing anchor")
	case r.Verified == "":
		return errors.New("missing verified: rules must be checked against a real artifact")
	case len(r.Examples) == 0:
		return errors.New("missing examples")
	case r.CPE != "" && (!strings.HasPrefix(r.CPE, "cpe:2.3:a:") || strings.Count(r.CPE, ":") != 4):
		return errors.New(`cpe must look like "cpe:2.3:a:vendor:product"`)
	}
	switch r.Confidence {
	case finding.ConfidenceHigh, finding.ConfidenceMedium, finding.ConfidenceLow:
	default:
		return fmt.Errorf("invalid confidence %q", r.Confidence)
	}
	re, err := regexp.Compile(r.Pattern)
	if err != nil {
		return fmt.Errorf("pattern: %w", err)
	}
	r.re, r.vIdx = re, re.SubexpIndex("version")
	if r.vIdx < 0 {
		return errors.New(`pattern needs a named group "version"`)
	}
	r.anchorB = []byte(r.Anchor)
	for _, req := range r.Requires {
		if req == "" {
			return errors.New("empty requires entry")
		}
		r.requireB = append(r.requireB, []byte(req))
	}
	for _, ex := range r.Examples {
		if !strings.Contains(ex.String, r.Anchor) {
			return fmt.Errorf("example %q does not contain the anchor", ex.String)
		}
	}
	return nil
}

// cpeFor returns the full CPE 2.3 name for a version.
func (r *rule) cpeFor(version string) string {
	if r.CPE == "" {
		return ""
	}
	return r.CPE + ":" + version + ":*:*:*:*:*:*:*"
}

// defaultRules are the embedded rules. They are validated by the tests, so
// a failure here is a build defect.
var defaultRules = sync.OnceValue(func() *ruleSet {
	set, err := loadRules(data.Libraries)
	if err != nil {
		panic("inventory: embedded data/libraries.json is invalid: " + err.Error())
	}
	return set
})

// fileMatcher applies rules to the strings of one file.
type fileMatcher struct {
	rules    []*rule
	versions map[*rule]map[string]bool
	markers  map[string]bool
}

func newFileMatcher(rules []*rule) *fileMatcher {
	return &fileMatcher{rules: rules, versions: map[*rule]map[string]bool{}, markers: map[string]bool{}}
}

func (m *fileMatcher) feed(s []byte) {
	for _, r := range m.rules {
		for i, req := range r.requireB {
			if !m.markers[r.Requires[i]] && bytes.Contains(s, req) {
				m.markers[r.Requires[i]] = true
			}
		}
		if v, ok := r.match(s); ok {
			if m.versions[r] == nil {
				m.versions[r] = map[string]bool{}
			}
			m.versions[r][v] = true
		}
	}
}

type ruleMatch struct {
	rule    *rule
	version string
}

// results returns the matches that satisfy the rules' conditions, and a
// description of each discarded ambiguous match.
func (m *fileMatcher) results() (matches []ruleMatch, ambiguous []string) {
	// Versions identified by specific rules (e.g. "OpenSSL 3.5.1") are not
	// candidates for the bare version strings of unique rules (SQLite's
	// "3.49.1"): a library built with OpenSSL 3.5.1 is not SQLite 3.5.1.
	claimed := map[string]bool{}
	for _, r := range m.rules {
		if !r.Unique && m.satisfied(r) {
			for v := range m.versions[r] {
				claimed[v] = true
			}
		}
	}
	for _, r := range m.rules {
		vs := m.versions[r]
		if len(vs) == 0 || !m.satisfied(r) {
			continue
		}
		if r.Unique && len(vs) > 1 {
			var left []string
			for v := range vs {
				if !claimed[v] {
					left = append(left, v)
				}
			}
			if len(left) != 1 {
				ambiguous = append(ambiguous, fmt.Sprintf("%s: %d candidate versions; skipped as ambiguous", r.Name, len(vs)))
				continue
			}
			matches = append(matches, ruleMatch{rule: r, version: left[0]})
			continue
		}
		for v := range vs {
			matches = append(matches, ruleMatch{rule: r, version: v})
		}
	}
	return matches, ambiguous
}

// satisfied reports whether the markers rule r requires were all seen.
func (m *fileMatcher) satisfied(r *rule) bool {
	for _, req := range r.Requires {
		if !m.markers[req] {
			return false
		}
	}
	return true
}
