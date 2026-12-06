// Command update-secrets refreshes data/secrets-gitleaks.json from the
// default configuration of gitleaks (MIT), a widely used secret scanner.
//
// Only rules whose secret starts with a fixed prefix of at least three
// characters (glpat-, shpat_, hf_...) are imported: in compiled code,
// where variable names and values are separate strings, the rules that
// recognize a secret by a nearby keyword would mostly produce false
// positives. Rules
// that duplicate a rule of data/secrets.json are left out: those that
// match one of its examples, and those whose generated sample one of its
// rules matches. It is run by maintainers before a release, never during
// a scan.
//
//	go run ./tools/update-secrets
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"time"

	"github.com/jarsight/jarsight/internal/testutil/regexsample"
)

const (
	// Version is the gitleaks release the rules are taken from.
	Version        = "v8.30.1"
	configURL      = "https://raw.githubusercontent.com/gitleaks/gitleaks/" + Version + "/config/gitleaks.toml"
	userAgent      = "jarsight-update-secrets (+https://github.com/jarsight/jarsight)"
	maxDownload    = 8 << 20
	requestTimeout = 60 * time.Second
	// minPrefix is the shortest literal prefix a secret must start with.
	minPrefix = 3
	// assignment is the "keyword = value" operator of the patterns that
	// gitleaks generates for secrets recognized by a nearby keyword.
	assignment = `(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)`
)

// Imported secrets are CRITICAL: anyone who downloads the app can extract
// them, and these tokens give access to a company's code, data, servers or
// payments. Users who know a token is harmless leave it out with
// --ignore-rule. lowSeverity lists the exceptions: keys meant to ship in
// client apps, and test keys, which cannot reach live data.
var lowSeverity = map[string]string{
	"flutterwave-public-key":     "public key, meant for client apps",
	"flutterwave-encryption-key": "only test keys (FLWSECK_TEST-) are recognized",
	"flutterwave-secret-key":     "only test keys (FLWSECK_TEST-) are recognized",
	"easypost-test-api-token":    "test key",
}

// File is the format of data/secrets-gitleaks.json.
type File struct {
	Schema      int    `json:"schema"`
	About       string `json:"about"`
	Source      string `json:"source"`
	License     string `json:"license"`
	Attribution string `json:"attribution"`
	Rules       []Rule `json:"rules"`
}

// Rule is an imported rule, in the format of data/secrets.json plus a
// minimum entropy.
type Rule struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Anchors     []string `json:"anchors"`
	Pattern     string   `json:"pattern"`
	MinEntropy  float64  `json:"minEntropy,omitempty"`
	CWE         []string `json:"cwe"`
	Description string   `json:"description"`
	References  []string `json:"references"`
	Source      string   `json:"source"`
}

// duplicates are rules covered by a rule of data/secrets.json that the
// sample test does not catch, with the rule that covers them.
var duplicates = map[string]string{
	"private-key": "private-key",
}

// titles replace titles that cannot be derived from a description.
var titles = map[string]string{
	"aws-amazon-bedrock-api-key-long-lived":  "Amazon Bedrock API key (long-lived)",
	"aws-amazon-bedrock-api-key-short-lived": "Amazon Bedrock API key (short-lived)",
	"clickhouse-cloud-api-secret-key":        "ClickHouse Cloud API secret key",
	"flutterwave-public-key":                 "Flutterwave public key",
	"notion-api-token":                       "Notion API token",
}

// ownRules mirrors the parts of data/secrets.json used here.
type ownRules struct {
	Rules []struct {
		ID       string   `json:"id"`
		Pattern  string   `json:"pattern"`
		Examples []string `json:"examples"`
		re       *regexp.Regexp
	} `json:"rules"`
}

func main() {
	in := flag.String("in", "", "read gitleaks.toml from this file instead of downloading it")
	own := flag.String("own", "data/secrets.json", "Jarsight's own rules, to leave out duplicates")
	out := flag.String("out", "data/secrets-gitleaks.json", "output file")
	flag.Parse()
	log.SetFlags(0)

	var src []byte
	var err error
	if *in != "" {
		src, err = os.ReadFile(*in)
	} else {
		src, err = get(context.Background(), configURL)
	}
	if err != nil {
		log.Fatal(err)
	}
	doc, err := parseTOML(string(src))
	if err != nil {
		log.Fatal(err)
	}
	ownData, err := os.ReadFile(*own)
	if err != nil {
		log.Fatal(err)
	}
	var mine ownRules
	if err := json.Unmarshal(ownData, &mine); err != nil {
		log.Fatal(err)
	}
	for i := range mine.Rules {
		mine.Rules[i].re = regexp.MustCompile(mine.Rules[i].Pattern)
	}

	f := File{
		Schema: 1,
		About: "Secret patterns imported from gitleaks by tools/update-secrets: only rules whose secret starts with " +
			"a fixed prefix, without duplicates of secrets.json. Do not edit by hand; regenerate it.",
		Source:  configURL,
		License: "MIT",
		Attribution: "Secret patterns from gitleaks " + Version + " (https://github.com/gitleaks/gitleaks), " +
			"Copyright (c) 2019 Zachary Rice, MIT License.",
	}
	skipped := map[string][]string{}
	for _, t := range doc.tables["rules"] {
		r, reason := convert(t, mine)
		if reason != "" {
			id, _ := t["id"].(string)
			skipped[reason] = append(skipped[reason], id)
			continue
		}
		f.Rules = append(f.Rules, r)
	}
	slices.SortFunc(f.Rules, func(a, b Rule) int { return cmp.Compare(a.ID, b.ID) })

	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, append(b, '\n'), 0o600); err != nil {
		log.Fatal(err)
	}
	log.Printf("%s: %d rules imported from gitleaks %s (%d in its configuration)", *out, len(f.Rules), Version, len(doc.tables["rules"]))
	reasons := make([]string, 0, len(skipped))
	for k := range skipped {
		reasons = append(reasons, k)
	}
	slices.Sort(reasons)
	for _, k := range reasons {
		log.Printf("  left out, %s: %d (%s)", k, len(skipped[k]), strings.Join(skipped[k], ", "))
	}
}

// convert turns a gitleaks rule into a Jarsight rule, or returns why it
// is left out.
func convert(t tomlTable, mine ownRules) (Rule, string) {
	id, _ := t["id"].(string)
	desc, _ := t["description"].(string)
	src, ok := t["regex"].(string)
	switch {
	case id == "" || desc == "":
		return Rule{}, "no id or description"
	case !ok:
		return Rule{}, "no pattern (file name rules)"
	}
	for _, a := range listOf(t["allowlists"]) {
		for k := range a {
			if k != "paths" && k != "description" {
				return Rule{}, "allowlist the scan cannot apply"
			}
		}
	}
	if strings.Contains(src, assignment) {
		// In compiled code the keyword and the value are separate strings,
		// and these secrets' own prefixes (key-, live, pk.) are common.
		return Rule{}, "secret recognized by a nearby keyword"
	}
	re, err := syntax.Parse(src, syntax.Perl)
	if err != nil {
		return Rule{}, "pattern Go cannot parse"
	}
	group := 0
	if g, ok := t["secretGroup"].(float64); ok {
		group = int(g)
	} else if re.MaxCap() >= 1 {
		group = 1
	}
	anchors := secretPrefixes(re, group)
	if len(anchors) == 0 {
		return Rule{}, "secret without a fixed prefix"
	}
	for _, a := range anchors {
		if len(a) < minPrefix {
			return Rule{}, fmt.Sprintf("prefix shorter than %d characters", minPrefix)
		}
	}
	slices.Sort(anchors)
	anchors = slices.Compact(anchors)

	pattern, err := nameGroup(src, group)
	if err != nil {
		return Rule{}, "pattern Go cannot parse"
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil || compiled.SubexpIndex("secret") < 0 {
		return Rule{}, "pattern Go cannot parse"
	}
	if _, ok := duplicates[id]; ok {
		return Rule{}, "duplicate of a rule of secrets.json"
	}
	sample, err := regexsample.Generate(pattern)
	if err != nil {
		return Rule{}, "no sample could be generated to test it"
	}
	for _, o := range mine.Rules {
		if o.re.MatchString(sample) {
			return Rule{}, "duplicate of a rule of secrets.json"
		}
		for _, ex := range o.Examples {
			if compiled.MatchString(ex) {
				return Rule{}, "duplicate of a rule of secrets.json"
			}
		}
	}

	severity := "CRITICAL"
	if _, ok := lowSeverity[id]; ok {
		severity = "LOW"
	}
	ent, _ := t["entropy"].(float64)
	return Rule{
		ID:       "gl-" + id,
		Title:    title(id, desc),
		Severity: severity,
		Anchors:  anchors,
		Pattern:  pattern,
		// gitleaks measures entropy on the secret group, as Jarsight does.
		MinEntropy: ent,
		CWE:        []string{"CWE-798"},
		Description: strings.TrimSpace(desc) + " A credential embedded in the app can be extracted by anyone who " +
			"downloads it: revoke it and move the operation that needs it to a backend.",
		References: []string{"https://github.com/gitleaks/gitleaks/blob/" + Version + "/config/gitleaks.toml"},
		Source:     "gitleaks " + Version + " rule " + id,
	}, ""
}

func listOf(v any) []tomlTable {
	l, _ := v.([]tomlTable)
	return l
}

// nameGroup names capture group n (0: the whole pattern) "secret".
func nameGroup(src string, n int) (string, error) {
	if n == 0 {
		return "(?P<secret>" + src + ")", nil
	}
	count := 0
	inClass := false
	for i := 0; i < len(src); i++ {
		switch c := src[i]; {
		case c == '\\':
			i++
		case inClass:
			if c == ']' {
				inClass = false
			}
		case c == '[':
			inClass = true
			// A ']' right after '[' or '[^' is a literal.
			if strings.HasPrefix(src[i+1:], "^]") {
				i += 2
			} else if strings.HasPrefix(src[i+1:], "]") {
				i++
			}
		case c == '(':
			if strings.HasPrefix(src[i+1:], "?") {
				if strings.HasPrefix(src[i+1:], "?P<") || strings.HasPrefix(src[i+1:], "?<") {
					count++
					if count == n {
						return "", fmt.Errorf("group %d is already named", n)
					}
				}
				continue
			}
			count++
			if count == n {
				return src[:i+1] + "?P<secret>" + src[i+1:], nil
			}
		}
	}
	return "", fmt.Errorf("no capture group %d", n)
}

var reTitle = regexp.MustCompile(`^(?:Discovered|Identified|Detected|Found|Uncovered)\s+(?:an?\s+)?(?:(?:possible|potential)\s+)?(.+?)(?:,|\.(?:\s|$)|\s+(?:which|that|potentially|posing|risking|exposing|allowing|enabling|leading|compromising|threatening)\b|$)`)

// title derives a short title from a gitleaks description ("Uncovered a
// GitHub Personal Access Token, potentially leading to...").
func title(id, desc string) string {
	if t, ok := titles[id]; ok {
		return t
	}
	if m := reTitle.FindStringSubmatch(strings.TrimSpace(desc)); m != nil && len(m[1]) <= 80 && strings.Contains(m[1], " ") {
		t := m[1]
		return strings.ToUpper(t[:1]) + t[1:]
	}
	return strings.ReplaceAll(id, "-", " ")
}

func get(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxDownload))
}
