package secrets

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/jarsight/jarsight/internal/finding"
)

// rule is a secret detection rule from data/secrets.json.
type rule struct {
	ID              string           `json:"id"`
	Title           string           `json:"title"`
	Severity        finding.Severity `json:"severity"`
	Anchors         []string         `json:"anchors"`
	Pattern         string           `json:"pattern"`
	Public          bool             `json:"public"`
	CWE             []string         `json:"cwe"`
	Description     string           `json:"description"`
	References      []string         `json:"references"`
	Source          string           `json:"source"`
	Ignore          []string         `json:"ignore"`
	Examples        []string         `json:"examples"`
	Counterexamples []string         `json:"counterexamples"`

	re      *regexp.Regexp
	sIdx    int
	mIdx    int // optional group "material", fingerprinted instead of "secret"
	anchors [][]byte
	ignore  map[string]bool
}

type ruleFile struct {
	Schema int     `json:"schema"`
	About  string  `json:"about"`
	Rules  []*rule `json:"rules"`
}

// loadRules parses and validates a rules file.
func loadRules(b []byte) ([]*rule, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var f ruleFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("decode rules: %w", err)
	}
	if f.Schema != 1 {
		return nil, fmt.Errorf("unsupported rules schema %d", f.Schema)
	}
	seen := map[string]bool{}
	for i, r := range f.Rules {
		if err := r.compile(); err != nil {
			return nil, fmt.Errorf("rule %d (%q): %w", i, r.ID, err)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("rule %q: duplicate id", r.ID)
		}
		seen[r.ID] = true
	}
	return f.Rules, nil
}

func (r *rule) compile() error {
	switch {
	case r.ID == "":
		return errors.New("missing id")
	case r.Title == "" || r.Description == "":
		return errors.New("missing title or description")
	case r.Severity == finding.SeverityUnknown:
		return errors.New("missing severity")
	case len(r.Anchors) == 0:
		return errors.New("missing anchors")
	case r.Source == "":
		return errors.New("missing source: document where the format comes from")
	case len(r.Examples) == 0:
		return errors.New("missing examples")
	case len(r.References) == 0:
		return errors.New("missing references")
	}
	re, err := regexp.Compile(r.Pattern)
	if err != nil {
		return fmt.Errorf("pattern: %w", err)
	}
	r.re, r.sIdx = re, re.SubexpIndex("secret")
	if r.sIdx < 0 {
		return errors.New(`pattern needs a named group "secret"`)
	}
	r.mIdx = re.SubexpIndex("material")
	for _, a := range r.Anchors {
		if a == "" {
			return errors.New("empty anchor")
		}
		r.anchors = append(r.anchors, []byte(a))
	}
	r.ignore = map[string]bool{}
	for _, v := range r.Ignore {
		r.ignore[v] = true
	}
	for _, ex := range r.Examples {
		if !r.hasAnchor([]byte(ex)) {
			return fmt.Errorf("example %q contains none of the anchors", ex)
		}
	}
	return nil
}

func (r *rule) hasAnchor(s []byte) bool {
	for _, a := range r.anchors {
		if bytes.Contains(s, a) {
			return true
		}
	}
	return false
}

// match is a secret found by a rule: the value shown in reports and the
// material its fingerprint is computed from. They differ for rules such as
// private keys, where the value is the key type and the material the key.
type match struct{ value, material string }

// matches returns the secrets s contains according to the rule.
func (r *rule) matches(s []byte) []match {
	if !r.hasAnchor(s) {
		return nil
	}
	var out []match
	for _, m := range r.re.FindAllSubmatchIndex(s, -1) {
		v := string(s[m[2*r.sIdx]:m[2*r.sIdx+1]])
		if r.ignore[v] {
			continue
		}
		material := v
		if r.mIdx >= 0 && m[2*r.mIdx] >= 0 {
			material = string(s[m[2*r.mIdx]:m[2*r.mIdx+1]])
		}
		out = append(out, match{v, material})
	}
	return out
}

// find returns the values of the secrets s contains.
func (r *rule) find(s []byte) []string {
	var out []string
	for _, m := range r.matches(s) {
		out = append(out, m.value)
	}
	return out
}

// redact shortens a secret so that a report identifies it without
// disclosing it: a prefix (a quarter of the value, or the type prefix plus
// a few characters) and the last 4 characters, never more than half of
// the value in total.
func redact(v string, anchors []string) string {
	if len(v) <= 12 {
		return strings.Repeat("*", len(v))
	}
	keep := len(v) / 4
	for _, a := range anchors {
		if strings.HasPrefix(v, a) {
			keep = max(keep, len(a)+4)
		}
	}
	keep = min(keep, len(v)/2-4)
	return v[:keep] + "…" + v[len(v)-4:]
}
