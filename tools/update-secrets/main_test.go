package main

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"testing"
)

func TestParseTOML(t *testing.T) {
	const src = `# comment
title = "gitleaks config"
minVersion = "v8.25.0"

[allowlist]
paths = [
    '''gitleaks\.toml''',
    "a\"b\\cA",
]

[[rules]]
id = "one"
regex = '''ghp_[0-9a-zA-Z]{36}'''
entropy = 3.5
keywords = ["ghp_"] # trailing comment

[[rules.allowlists]]
paths = ['''README\.md$''']

[[rules]]
id = "two"
secretGroup = 2
`
	doc, err := parseTOML(src)
	if err != nil {
		t.Fatal(err)
	}
	if doc.root["title"] != "gitleaks config" {
		t.Errorf("title = %v", doc.root["title"])
	}
	paths, _ := doc.root["allowlist"].(tomlTable)["paths"].([]string)
	if !slices.Equal(paths, []string{`gitleaks\.toml`, `a"b\cA`}) {
		t.Errorf("paths = %q", paths)
	}
	rules := doc.tables["rules"]
	if len(rules) != 2 {
		t.Fatalf("rules = %v", rules)
	}
	if rules[0]["regex"] != `ghp_[0-9a-zA-Z]{36}` || rules[0]["entropy"] != 3.5 || rules[1]["secretGroup"] != 2.0 {
		t.Errorf("rules = %v", rules)
	}
	if al := listOf(rules[0]["allowlists"]); len(al) != 1 {
		t.Errorf("allowlists = %v", rules[0]["allowlists"])
	}
	for _, bad := range []string{`x = "unterminated`, `[[rules.allowlists]]`, `x = what`, `= 1`, `x = """multi"""`} {
		if _, err := parseTOML(bad); err == nil {
			t.Errorf("parseTOML(%q) succeeded", bad)
		}
	}
}

func TestNameGroup(t *testing.T) {
	tests := []struct {
		src  string
		n    int
		want string
	}{
		{`ghp_[a-z]{4}`, 0, `(?P<secret>ghp_[a-z]{4})`},
		{`\b(ghp_[a-z]{4})\b`, 1, `\b(?P<secret>ghp_[a-z]{4})\b`},
		{`(?i)(?:key)[=:](tok_\w+)`, 1, `(?i)(?:key)[=:](?P<secret>tok_\w+)`},
		{`[(\]](a)(b)`, 2, `[(\]](a)(?P<secret>b)`},
		{`\((a)`, 1, `\((?P<secret>a)`},
		{`[]()](x)`, 1, `[]()](?P<secret>x)`},
	}
	for _, tt := range tests {
		got, err := nameGroup(tt.src, tt.n)
		if err != nil || got != tt.want {
			t.Errorf("nameGroup(%q, %d) = %q, %v; want %q", tt.src, tt.n, got, err, tt.want)
			continue
		}
		if regexp.MustCompile(got).SubexpIndex("secret") != tt.n && tt.n > 0 {
			t.Errorf("%q: secret is not group %d", got, tt.n)
		}
	}
	if _, err := nameGroup(`(a)`, 2); err == nil {
		t.Error("missing group accepted")
	}
}

func TestSecretPrefixes(t *testing.T) {
	tests := []struct {
		src   string
		group int
		want  []string
	}{
		{`ghp_[0-9a-zA-Z]{36}`, 0, []string{"ghp_"}},
		{`\b(xox[bp]-[0-9]+)`, 1, []string{"xoxb-", "xoxp-"}},
		{`(?:sk|rk)_live_[a-z]+`, 0, []string{"sk_live_", "rk_live_"}},
		{`(?i)\b(npm_[a-z0-9]{36})`, 1, []string{"npm_", "npM_", "nPm_", "nPM_", "Npm_", "NpM_", "NPm_", "NPM_"}},
		{`key=([a-z0-9]{32})`, 1, nil},
		{`(?:ab)?cd`, 0, nil},
		{`[a-z]+tok_`, 0, nil},
	}
	for _, tt := range tests {
		re, err := syntax.Parse(tt.src, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		got := secretPrefixes(re, tt.group)
		slices.Sort(got)
		want := slices.Clone(tt.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("secretPrefixes(%q) = %q, want %q", tt.src, got, want)
		}
	}
}

func TestTitle(t *testing.T) {
	tests := map[[2]string]string{
		{"github-pat", "Uncovered a GitHub Personal Access Token, potentially leading to..."}: "GitHub Personal Access Token",
		{"flyio", "Uncovered a Fly.io API key."}:                                              "Fly.io API key",
		{"x", "Found a possible 1Password secret key, which ..."}:                             "1Password secret key",
		{"notion-api-token", "Notion API token"}:                                              "Notion API token",
		{"some-rule", "Identified a pattern that may indicate..."}:                            "some rule",
	}
	for in, want := range tests {
		if got := title(in[0], in[1]); got != want {
			t.Errorf("title(%q) = %q, want %q", in, got, want)
		}
	}
}
