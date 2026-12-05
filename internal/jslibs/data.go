package jslibs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"sync"

	"github.com/jarsight/jarsight/data"
	"github.com/jarsight/jarsight/internal/finding"
)

// versionPlaceholder marks the version in Retire.js patterns, and
// versionPattern is the regular expression Retire.js replaces it with.
const (
	versionPlaceholder = "§§version§§"
	versionPattern     = `[0-9][0-9.a-z_\-]+`
)

// Database is the content of data/retire-jslibs.json.
type Database struct {
	Source      string     `json:"source"`
	License     string     `json:"license"`
	Attribution string     `json:"attribution"`
	Retrieved   string     `json:"retrieved"`
	Libraries   []*Library `json:"libraries"`
}

// Library is a JavaScript library and how to recognize it.
type Library struct {
	Name            string          `json:"name"`
	NPM             string          `json:"npm,omitempty"`
	Filename        []string        `json:"filename,omitempty"`
	Filecontent     []string        `json:"filecontent,omitempty"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`

	filename []*regexp.Regexp
	content  []*regexp.Regexp
	// literals[i] is a string every match of content[i] contains, checked
	// first because a substring search is much cheaper than the regexp.
	literals [][]byte
}

// Vulnerability is a vulnerable version range of a library.
type Vulnerability struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Severity string   `json:"severity"`
	Summary  string   `json:"summary,omitempty"`
	CWE      []string `json:"cwe,omitempty"`
	Info     []string `json:"info,omitempty"`
	Ranges   []Range  `json:"ranges"`
}

// Range is a set of versions: at or above AtOrAbove (if set) and below
// Below (if set), except those in Excludes.
type Range struct {
	AtOrAbove string   `json:"at_or_above,omitempty"`
	Below     string   `json:"below,omitempty"`
	Excludes  []string `json:"excludes,omitempty"`
}

var (
	dbOnce sync.Once
	db     *Database
)

// defaultDatabase returns the embedded Retire.js data. It panics if the
// data is invalid; the tests load it, so that cannot ship.
func defaultDatabase() *Database {
	dbOnce.Do(func() {
		d, err := loadDatabase(data.RetireJSLibs)
		if err != nil {
			panic(fmt.Sprintf("jslibs: invalid embedded data: %v", err))
		}
		db = d
	})
	return db
}

func loadDatabase(raw []byte) (*Database, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var d Database
	if err := dec.Decode(&d); err != nil {
		return nil, err
	}
	for _, lib := range d.Libraries {
		if lib.Name == "" {
			return nil, fmt.Errorf("library without a name")
		}
		var err error
		if lib.filename, err = compile(lib.Filename, true); err != nil {
			return nil, fmt.Errorf("%s: %w", lib.Name, err)
		}
		if lib.content, err = compile(lib.Filecontent, false); err != nil {
			return nil, fmt.Errorf("%s: %w", lib.Name, err)
		}
		for _, re := range lib.content {
			lib.literals = append(lib.literals, requiredLiteral(re.String()))
		}
		for _, v := range lib.Vulnerabilities {
			if v.ID == "" || len(v.Ranges) == 0 {
				return nil, fmt.Errorf("%s: vulnerability without an ID or ranges", lib.Name)
			}
			if _, err := finding.ParseSeverity(v.Severity); err != nil {
				return nil, fmt.Errorf("%s: %s: %w", lib.Name, v.ID, err)
			}
		}
	}
	return &d, nil
}

// compile turns Retire.js patterns into regular expressions whose first
// group captures the version. File name patterns must match the whole name.
func compile(patterns []string, whole bool) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		if !strings.Contains(p, versionPlaceholder) {
			return nil, fmt.Errorf("pattern %q has no version placeholder", p)
		}
		expr := strings.ReplaceAll(p, versionPlaceholder, versionPattern)
		if whole {
			expr = "^(?:" + expr + ")$"
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, err
		}
		if re.NumSubexp() < 1 {
			return nil, fmt.Errorf("pattern %q captures no version", p)
		}
		out = append(out, re)
	}
	return out, nil
}

func (l *Library) matchFilename(name string) string {
	for _, re := range l.filename {
		if m := re.FindStringSubmatch(name); m != nil {
			if v := cleanVersion(m[1]); v != "" {
				return v
			}
		}
	}
	return ""
}

func (l *Library) matchContent(content []byte) string {
	for i, re := range l.content {
		if lit := l.literals[i]; len(lit) > 0 && !bytes.Contains(content, lit) {
			continue
		}
		if m := re.FindSubmatch(content); m != nil {
			if v := cleanVersion(string(m[1])); v != "" {
				return v
			}
		}
	}
	return ""
}

// cleanVersion drops what Retire.js's greedy version pattern can swallow
// from a file name, as in jquery-1.12.4.min.js, and rejects odd values.
func cleanVersion(v string) string {
	for _, suffix := range []string{".min", "-min", ".slim", ".js", "."} {
		v = strings.TrimSuffix(v, suffix)
	}
	if v == "" || len(v) > 40 {
		return ""
	}
	return v
}

// requiredLiteral returns the longest case-sensitive literal that every
// match of expr contains, or nil: the longest literal among the top-level
// parts of the expression that must all match in sequence.
func requiredLiteral(expr string) []byte {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil
	}
	re = re.Simplify()
	for re.Op == syntax.OpCapture {
		re = re.Sub[0]
	}
	parts := []*syntax.Regexp{re}
	if re.Op == syntax.OpConcat {
		parts = re.Sub
	}
	var best []byte
	for _, p := range parts {
		for p.Op == syntax.OpCapture {
			p = p.Sub[0]
		}
		if p.Op == syntax.OpLiteral && p.Flags&syntax.FoldCase == 0 && len(string(p.Rune)) > len(best) {
			best = []byte(string(p.Rune))
		}
	}
	if len(best) < 3 {
		return nil
	}
	return best
}

func (l *Library) purl(version string) string {
	if l.NPM != "" {
		return finding.NPMPURL(l.NPM, version)
	}
	return finding.GenericPURL(l.Name, version)
}

// affects reports whether version is in one of the ranges, and the
// version that fixes it (the upper bound of the matching range).
func (v *Vulnerability) affects(version string) (fixed string, ok bool) {
	for _, r := range v.Ranges {
		if r.AtOrAbove != "" && compareVersions(version, r.AtOrAbove) < 0 {
			continue
		}
		if r.Below != "" && compareVersions(version, r.Below) >= 0 {
			continue
		}
		excluded := false
		for _, x := range r.Excludes {
			if compareVersions(version, x) == 0 {
				excluded = true
			}
		}
		if !excluded {
			if isSentinel(r.Below) {
				return "", true
			}
			return r.Below, true
		}
	}
	return "", false
}

// isSentinel reports whether a range bound is one of the placeholders
// Retire.js uses for "every version" (999.999.999, 2.999.999...), which is
// no real fixed version.
func isSentinel(v string) bool {
	return strings.HasSuffix(v, ".999.999") || strings.HasPrefix(v, "999")
}

// compareVersions compares versions the way Retire.js does: dot- or
// dash-separated parts, numeric parts as numbers, a missing part as 0, and
// a numeric part above a textual one, so that 1.0.0 > 1.0.0-beta1.
func compareVersions(a, b string) int {
	pa, pb := splitVersion(a), splitVersion(b)
	for i := range max(len(pa), len(pb)) {
		x, y := part(pa, i), part(pb, i)
		xn, xerr := strconv.Atoi(x)
		yn, yerr := strconv.Atoi(y)
		switch {
		case xerr == nil && yerr == nil:
			if xn != yn {
				return cmpInt(xn, yn)
			}
		case xerr == nil:
			return 1
		case yerr == nil:
			return -1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	return 0
}

func splitVersion(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '-' })
}

func part(parts []string, i int) string {
	if i < len(parts) {
		return parts[i]
	}
	return "0"
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	return 1
}
