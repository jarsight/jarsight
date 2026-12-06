package secrets

import (
	"regexp/syntax"
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/data"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
	"github.com/jarsight/jarsight/internal/testutil/regexsample"
)

// Imported rules have no examples: a sample generated from each pattern
// must be proposed by the anchor index and found by the rule, and must not
// be found by any rule of Jarsight's own (no duplicates).
func TestImportedRules(t *testing.T) {
	f, err := loadRuleFile(data.SecretsGitleaks, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Rules) < 80 {
		t.Errorf("only %d imported rules", len(f.Rules))
	}
	if !strings.Contains(f.Attribution, "gitleaks") || f.License != "MIT" {
		t.Errorf("attribution %q, license %q", f.Attribution, f.License)
	}
	own, err := loadRules(data.Secrets)
	if err != nil {
		t.Fatal(err)
	}
	rs := defaultRules()
	for _, r := range f.Rules {
		t.Run(r.ID, func(t *testing.T) {
			if !strings.HasPrefix(r.ID, "gl-") {
				t.Errorf("imported rule IDs start with gl-")
			}
			sample, err := regexsample.Generate(r.Pattern)
			if err != nil {
				t.Fatal(err)
			}
			if got := r.find([]byte(sample)); len(got) == 0 {
				t.Errorf("sample %q not found (entropy %.2f, min %.2f)", sample, entropy(sample), r.MinEntropy)
			}
			proposed := false
			rs.index.candidates([]byte(sample), newAnchorScratch(len(rs.rules)), func(i int, _ []int) {
				proposed = proposed || rs.rules[i].ID == r.ID
			})
			if !proposed {
				t.Errorf("anchor index does not propose the rule for %q (anchors %q)", sample, r.Anchors)
			}
			for _, o := range own {
				if got := o.find([]byte(sample)); len(got) != 0 {
					t.Errorf("sample %q also found by rule %s", sample, o.ID)
				}
			}
		})
	}
}

func TestLoadImportedRuleFile(t *testing.T) {
	const rule = `{"id":"gl-x","title":"T","severity":"MEDIUM","anchors":["tok_"],"pattern":"(?P<secret>tok_[a-z]{4})","description":"D","references":["https://example.com"],"source":"gitleaks"}`
	if _, err := loadRuleFile([]byte(`{"schema":1,"rules":[`+rule+`]}`), true); err == nil {
		t.Error("imported file without attribution accepted")
	}
	if _, err := loadRuleFile([]byte(`{"schema":1,"source":"s","license":"MIT","attribution":"a","rules":[`+rule+`]}`), true); err != nil {
		t.Errorf("valid imported file: %v", err)
	}
	if _, err := loadRuleFile([]byte(`{"schema":1,"rules":[`+rule+`]}`), false); err == nil || !strings.Contains(err.Error(), "examples") {
		t.Errorf("own rule without examples: %v", err)
	}
}

func TestEntropy(t *testing.T) {
	for s, want := range map[string]float64{"": 0, "aaaa": 0, "abab": 1, "abcd": 2} {
		if got := entropy(s); got != want {
			t.Errorf("entropy(%q) = %v, want %v", s, got, want)
		}
	}
	r := &rule{ID: "x", Title: "T", Severity: 3, Anchors: []string{"tok_"}, Pattern: `(?P<secret>tok_[a-z]{8})`,
		Description: "D", References: []string{"r"}, Source: "s", imported: true, MinEntropy: 3}
	if err := r.compile(); err != nil {
		t.Fatal(err)
	}
	if got := r.find([]byte("tok_aaaaaaaa")); len(got) != 0 {
		t.Errorf("low-entropy placeholder found: %v", got)
	}
	if got := r.find([]byte("tok_qwertyui")); len(got) != 1 {
		t.Errorf("high-entropy value not found: %v", got)
	}
}

func TestAnchorIndex(t *testing.T) {
	rules := []*rule{{Anchors: []string{"ghp_", "gho_"}}, {Anchors: []string{"hp_x"}}, {Anchors: []string{"AIza"}}, {Anchors: []string{"p_"}}}
	idx := newAnchorIndex(rules)
	tests := map[string][]int{
		"":               nil,
		"nothing here":   nil,
		"x ghp_abc":      {0, 3},
		"GHO_ABC":        nil,       // case-sensitive
		"ghp_xyz":        {0, 1, 3}, // overlapping anchors
		"key=AIza... p_": {2, 3},
	}
	sc := newAnchorScratch(len(rules))
	for s, want := range tests {
		var got []int
		idx.candidates([]byte(s), sc, func(i int, _ []int) { got = append(got, i) })
		if len(got) != len(want) {
			t.Errorf("%q: got %v, want %v", s, got, want)
			continue
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("%q: got %v, want %v", s, got, want)
			}
		}
		for i := range sc.seen {
			if sc.seen[i] || sc.many[i] || len(sc.hits[i]) > 0 {
				t.Fatalf("scratch space not reset at %d", i)
			}
		}
	}
}

func TestAnchorOffsets(t *testing.T) {
	idx := newAnchorIndex([]*rule{{Anchors: []string{"tok_"}}, {Anchors: []string{"ok_"}}})
	sc := newAnchorScratch(2)
	got := map[int][]int{}
	idx.candidates([]byte("tok_ x tok_"), sc, func(r int, starts []int) { got[r] = slices.Clone(starts) })
	if !slices.Equal(got[0], []int{0, 7}) || !slices.Equal(got[1], []int{1, 8}) {
		t.Errorf("offsets = %v", got)
	}
	many := []byte(strings.Repeat("tok_ ", maxHits+1))
	idx.candidates(many, sc, func(r int, starts []int) {
		if starts != nil {
			t.Errorf("rule %d: %d offsets past maxHits", r, len(starts))
		}
	})
}

// Searching windows around the anchors finds what searching the whole
// string finds: secrets far apart, close together, at both ends, and one
// longer than a window, which falls back to the whole string.
func TestMatchesNear(t *testing.T) {
	r := &rule{ID: "x", Title: "T", Severity: 3, Anchors: []string{"tok_"}, Pattern: `(?P<secret>tok_[a-z0-9]{8,})`,
		Description: "D", References: []string{"r"}, Source: "s", imported: true}
	if err := r.compile(); err != nil {
		t.Fatal(err)
	}
	idx := newAnchorIndex([]*rule{r})
	sc := newAnchorScratch(1)
	pad := func(n int) string { return strings.Repeat("-", n) }
	long := "tok_" + strings.Repeat("ab12", windowAfter/2)
	tests := map[string]string{
		"far apart": "tok_aaaa1111" + pad(windowMin) + "tok_bbbb2222" + pad(windowMin) + "tok_cccc3333",
		"close":     pad(windowMin) + "tok_aaaa1111 tok_bbbb2222" + pad(windowBefore+10) + "tok_cccc3333",
		"too long":  pad(windowMin) + long + pad(10),
		"at end":    pad(windowMin) + "tok_aaaa1111",
		"many":      pad(windowMin) + strings.Repeat("tok_aaaa1111 ", maxHits+5),
	}
	for name, s := range tests {
		var got []match
		idx.candidates([]byte(s), sc, func(_ int, starts []int) { got = r.matchesNear([]byte(s), starts) })
		if want := r.matches([]byte(s)); !slices.Equal(got, want) {
			t.Errorf("%s: windows found %d secrets, the whole string %d", name, len(got), len(want))
		}
	}
}

func TestMaxLength(t *testing.T) {
	tests := map[string]int{
		`tok_[a-z]{4}`:                           8,
		`\b(pat[[:alnum:]]{14}\.[a-f0-9]{64})\b`: 82,
		`(?:ab|cdef)?x`:                          5,
		`a+`:                                     -1,
		`a{2,}`:                                  -1,
		`(?i)k`:                                  4,
		`é`:                                      2,
		`\x{10000}{3}`:                           12,
		`[^a]`:                                   4,
	}
	for src, want := range tests {
		re, err := syntax.Parse(src, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		if got := maxLength(re); got != want {
			t.Errorf("maxLength(%q) = %d, want %d", src, got, want)
		}
	}
}

// Anchored matching at the anchors finds what a search finds, for every
// imported rule: secrets alone, after a word character (\b), at the start
// and the end of a long string, and next to each other.
func TestMatchesAt(t *testing.T) {
	f, err := loadRuleFile(data.SecretsGitleaks, true)
	if err != nil {
		t.Fatal(err)
	}
	anchored := 0
	for _, r := range f.Rules {
		if r.at == nil {
			continue
		}
		anchored++
		sample, err := regexsample.Generate(r.Pattern)
		if err != nil {
			t.Fatal(err)
		}
		pad := strings.Repeat("-", windowMin)
		idx := newAnchorIndex([]*rule{r})
		sc := newAnchorScratch(1)
		for _, s := range []string{
			pad + sample + pad,
			sample + pad + "x" + sample,
			pad + "x" + strings.TrimSpace(sample) + " " + pad,
			pad + sample + sample + "\\n" + sample,
		} {
			var got []match
			idx.candidates([]byte(s), sc, func(_ int, starts []int) { got = r.matchesNear([]byte(s), starts) })
			if want := r.matches([]byte(s)); !slices.Equal(got, want) {
				t.Errorf("%s: anchored matching found %d secrets, a search %d", r.ID, len(got), len(want))
			}
		}
	}
	if anchored < len(f.Rules)/2 {
		t.Errorf("only %d of %d imported rules use anchored matching", anchored, len(f.Rules))
	}
}

// An imported rule reports like Jarsight's own ones, from code and from a
// large minified script, and flags that its source must be credited.
func TestScanImported(t *testing.T) {
	var gl *rule
	for _, r := range defaultRules().rules {
		if r.ID == "gl-gitlab-pat" {
			gl = r
		}
	}
	if gl == nil {
		t.Fatal("no rule gl-gitlab-pat")
	}
	sample, err := regexsample.Generate(gl.Pattern)
	if err != nil {
		t.Fatal(err)
	}
	sample = strings.TrimSpace(sample)
	big := strings.Repeat("var a=1;", windowMin) + `var t="` + sample + `";`
	res := scan(t, apkgen.New().DEX("classes.dex", sample).Add("assets/www/main.js", []byte(big)))
	if !res.UsedImported {
		t.Error("UsedImported not set")
	}
	var paths []string
	for _, f := range res.Findings {
		if f.RuleID == "JRS-SECRET-GL-GITLAB-PAT" {
			paths = append(paths, f.Location.Path)
		}
	}
	if !slices.Equal(paths, []string{"assets/www/main.js", "classes.dex"}) && !slices.Equal(paths, []string{"classes.dex", "assets/www/main.js"}) {
		t.Errorf("findings in %v", paths)
	}
	if res := scan(t, apkgen.New().DEX("classes.dex", "nothing")); res.UsedImported {
		t.Error("UsedImported set without findings")
	}
	if !strings.Contains(Attribution(), "gitleaks") {
		t.Errorf("Attribution() = %q", Attribution())
	}
}

// Searching only next to anchors finds what a search of the whole string
// finds, for every rule, in long strings.
func FuzzMatchesNear(f *testing.F) {
	rs := defaultRules()
	for _, r := range rs.rules {
		if s, err := regexsample.Generate(r.Pattern); err == nil {
			f.Add(s, s, uint16(3))
		}
	}
	f.Fuzz(func(t *testing.T, a, b string, gap uint16) {
		s := []byte(a + strings.Repeat("=", windowMin+int(gap)) + b + a)
		rs.index.candidates(s, newAnchorScratch(len(rs.rules)), func(i int, starts []int) {
			r := rs.rules[i]
			if got, want := r.matchesNear(s, starts), r.matches(s); !slices.Equal(got, want) {
				t.Errorf("%s: near %q, whole string %q", r.ID, got, want)
			}
		})
	})
}
