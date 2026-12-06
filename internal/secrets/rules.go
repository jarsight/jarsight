package secrets

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode/utf8"

	"github.com/jarsight/jarsight/internal/finding"
)

// rule is a secret detection rule from data/secrets.json, or imported
// from gitleaks into data/secrets-gitleaks.json.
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
	// MinEntropy is the minimum Shannon entropy, in bits per character,
	// of a secret, which leaves out placeholders such as "xoxb-aaaa".
	MinEntropy float64 `json:"minEntropy"`

	// imported rules come from another project, without examples: the
	// test suite generates a sample for each.
	imported bool
	re       *regexp.Regexp
	// maxLen is the longest match of the pattern in bytes, or -1.
	maxLen int
	// at and atStart match the pattern anchored at an anchor, preceded by
	// one byte or at the start of the string. Only set for imported rules
	// whose secret starts with an anchor and is preceded only by
	// assertions such as \b, so that a match starts at an anchor.
	at, atStart *regexp.Regexp
	sIdx        int
	mIdx        int // optional group "material", fingerprinted instead of "secret"
	anchors     [][]byte
	ignore      map[string]bool
}

type ruleFile struct {
	Schema int    `json:"schema"`
	About  string `json:"about"`
	// Source, License and Attribution describe imported rules.
	Source      string  `json:"source"`
	License     string  `json:"license"`
	Attribution string  `json:"attribution"`
	Rules       []*rule `json:"rules"`
}

// loadRules parses and validates a rules file of Jarsight's own.
func loadRules(b []byte) ([]*rule, error) {
	f, err := loadRuleFile(b, false)
	if err != nil {
		return nil, err
	}
	return f.Rules, nil
}

// loadRuleFile parses and validates a rules file; imported files need an
// attribution, and their rules no examples.
func loadRuleFile(b []byte, imported bool) (*ruleFile, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var f ruleFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("decode rules: %w", err)
	}
	if f.Schema != 1 {
		return nil, fmt.Errorf("unsupported rules schema %d", f.Schema)
	}
	if imported && (f.Source == "" || f.License == "" || f.Attribution == "") {
		return nil, errors.New("imported rules need a source, a license and an attribution")
	}
	seen := map[string]bool{}
	for i, r := range f.Rules {
		r.imported = imported
		if err := r.compile(); err != nil {
			return nil, fmt.Errorf("rule %d (%q): %w", i, r.ID, err)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("rule %q: duplicate id", r.ID)
		}
		seen[r.ID] = true
	}
	return &f, nil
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
	case len(r.Examples) == 0 && !r.imported:
		return errors.New("missing examples")
	case r.MinEntropy < 0 || r.MinEntropy > 8:
		return errors.New("minEntropy must be between 0 and 8 bits per character")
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
	r.maxLen = -1
	if parsed, err := syntax.Parse(r.Pattern, syntax.Perl); err == nil {
		r.maxLen = maxLength(parsed)
		// The anchors of imported rules are prefixes of the secret (see
		// tools/update-secrets).
		if r.imported && secretFirst(parsed, r.sIdx) {
			r.at = regexp.MustCompile(`^(?s:.)(?:` + r.Pattern + `)`)
			r.atStart = regexp.MustCompile(`^(?:` + r.Pattern + `)`)
		}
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

// matches returns the secrets s contains according to the rule. Callers
// first check that s contains an anchor (see anchorIndex).
func (r *rule) matches(s []byte) []match {
	var out []match
	for _, m := range r.re.FindAllSubmatchIndex(s, -1) {
		if v, ok := r.collect(s, m); ok {
			out = append(out, v)
		}
	}
	return out
}

// collect turns submatch indices into a match, unless the value is
// ignored or has too little entropy.
func (r *rule) collect(s []byte, m []int) (match, bool) {
	v := string(s[m[2*r.sIdx]:m[2*r.sIdx+1]])
	if r.ignore[v] || (r.MinEntropy > 0 && entropy(v) < r.MinEntropy) {
		return match{}, false
	}
	material := v
	if r.mIdx >= 0 && m[2*r.mIdx] >= 0 {
		material = string(s[m[2*r.mIdx]:m[2*r.mIdx+1]])
	}
	return match{v, material}, true
}

// secretFirst reports whether only zero-width assertions (\b, ^...) can
// come before capture group sIdx in re.
func secretFirst(re *syntax.Regexp, sIdx int) bool {
	switch re.Op {
	case syntax.OpCapture:
		return re.Cap == sIdx
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			switch sub.Op {
			case syntax.OpEmptyMatch, syntax.OpWordBoundary, syntax.OpNoWordBoundary,
				syntax.OpBeginLine, syntax.OpBeginText:
				continue
			}
			return secretFirst(sub, sIdx)
		}
	}
	return false
}

// matchesAt finds the matches that start at the offsets starts, with the
// anchored patterns: unlike a search, an anchored match fails within a few
// bytes where there is no secret. Each attempt reads at most maxLen bytes
// past the anchor (one more shows that a match was not cut short), or, for
// patterns without a bound, windowAfter bytes, doubled while the match
// reaches the cut. Overlapping matches are skipped, as a search would.
func (r *rule) matchesAt(s []byte, starts []int) []match {
	var out []match
	end := 0
	for _, p := range starts {
		if p < end {
			continue
		}
		m := r.matchAt(s, p)
		if m == nil {
			continue
		}
		end = max(m[1], p+1)
		if v, ok := r.collect(s, m); ok {
			out = append(out, v)
		}
	}
	return out
}

func (r *rule) matchAt(s []byte, p int) []int {
	re, lo := r.at, p-1
	if p == 0 {
		re, lo = r.atStart, 0
	}
	n := windowAfter
	if r.maxLen >= 0 {
		n = r.maxLen + 1
	}
	for {
		hi := min(p+n, len(s))
		m := re.FindSubmatchIndex(s[lo:hi])
		if m == nil {
			return nil
		}
		if m[1] < hi-lo || hi == len(s) || r.maxLen >= 0 {
			for i := range m {
				if m[i] >= 0 {
					m[i] += lo
				}
			}
			m[0] = p
			return m
		}
		n *= 2
	}
}

// Windows around anchors: in strings longer than windowMin, a rule's
// pattern runs only around each anchor, which matters for multi-megabyte
// minified JavaScript files and short, common anchors. A match that
// contains the anchor fits in maxLen bytes on each side of it; for
// patterns without a bound, the window spans windowBefore bytes before
// the anchor and windowAfter bytes after it.
const (
	windowMin    = 4 << 10
	windowBefore = 256
	windowAfter  = 1 << 10
	// unbounded is the length maxLength gives up at.
	unbounded = 1 << 20
)

// maxLength returns the longest string re matches, in bytes, or -1 if it
// is unbounded (or longer than unbounded).
func maxLength(re *syntax.Regexp) int {
	n := 0
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			n += utf8.RuneLen(r)
		}
		if re.Flags&syntax.FoldCase != 0 {
			// Folded runes may be longer ("k" and the Kelvin sign).
			n = len(re.Rune) * utf8.UTFMax
		}
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		n = utf8.UTFMax
		if len(re.Rune) > 0 && re.Rune[len(re.Rune)-1] < utf8.RuneSelf {
			n = 1
		}
	case syntax.OpCapture, syntax.OpQuest:
		n = maxLength(re.Sub[0])
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			m := maxLength(sub)
			if m < 0 {
				return -1
			}
			n += m
		}
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			m := maxLength(sub)
			if m < 0 {
				return -1
			}
			n = max(n, m)
		}
	case syntax.OpRepeat:
		if re.Max < 0 {
			return -1
		}
		m := maxLength(re.Sub[0])
		if m < 0 || re.Max > unbounded {
			return -1
		}
		n = m * re.Max
	case syntax.OpStar, syntax.OpPlus:
		return -1
	}
	if n > unbounded {
		return -1
	}
	return n
}

// matchesNear is matches restricted to windows around the anchor offsets
// starts. A match that reaches the end of a window may continue past it,
// so the window then grows; one that reaches its start, inside s, may
// start earlier, so the rule then runs on the whole string instead.
func (r *rule) matchesNear(s []byte, starts []int) []match {
	if len(s) <= windowMin || starts == nil {
		return r.matches(s)
	}
	if r.at != nil {
		return r.matchesAt(s, starts)
	}
	before, after := windowBefore, windowAfter
	if r.maxLen >= 0 {
		// One more byte on each side, for \b and other assertions.
		before, after = r.maxLen+1, r.maxLen+1
	}
	var out []match
	end := 0
	for i := 0; i < len(starts); {
		lo := max(starts[i]-before, end)
		hi := min(starts[i]+after, len(s))
		for grow := after; ; grow *= 2 {
			// Merge the windows of the following anchors that overlap.
			for ; i < len(starts) && starts[i]-before <= hi; i++ {
				hi = max(hi, min(starts[i]+after, len(s)))
			}
			ms := r.re.FindAllSubmatchIndex(s[lo:hi], -1)
			if len(ms) == 0 {
				break
			}
			if ms[0][0] == 0 && lo > 0 {
				return r.matches(s)
			}
			if last := ms[len(ms)-1]; last[1] < hi-lo || hi == len(s) {
				break
			}
			hi = min(hi+grow, len(s))
		}
		out = append(out, r.matches(s[lo:hi])...)
		end = hi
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

// entropy returns the Shannon entropy of s in bits per byte.
func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	e := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			e -= p * math.Log2(p)
		}
	}
	return e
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
