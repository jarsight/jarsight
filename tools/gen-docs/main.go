// Command gen-docs writes the documentation website (site/docs/) from the
// rule catalog (internal/rules) and the command-line flags, so that the
// documentation always matches the code. Tests fail when site/docs/ is
// out of date:
//
//	go run ./tools/gen-docs
package main

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/jarsight/jarsight/internal/cli"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/rules"
)

//go:embed templates/*.html docs.css
var files embed.FS

const siteURL = "https://jarsight.dev"

// page is a page of the documentation.
type page struct {
	Path        string // URL path, e.g. "/docs/usage/"
	Template    string
	Title       string
	Description string
}

var pages = []page{
	{"/docs/", "getting-started.html", "Getting started",
		"Install Jarsight, scan your first APK and add it to your CI pipeline."},
	{"/docs/usage/", "usage.html", "Usage",
		"Every command, flag, exit code and environment variable of the jarsight command."},
	{"/docs/output/", "output.html", "Output formats",
		"The table, JSON, SARIF 2.1.0 and CycloneDX 1.6 reports Jarsight writes."},
	{"/docs/severities/", "severities.html", "Severities",
		"How Jarsight assigns CRITICAL, HIGH, MEDIUM and LOW to its findings, rule by rule."},
	{"/docs/rules/", "rules.html", "Rules",
		"Every Jarsight rule: what it detects, its severity, why it matters and how to fix it."},
}

// data is what the templates see.
type data struct {
	Page     page
	Pages    []page
	Sections []rules.Section
	Flags    []flag
	Levels   []levelGroup
	Counts   map[string]int
}

// flag is a flag of jarsight scan.
type flag struct {
	Name, Short, Type, Default, Usage string
}

// levelGroup lists the rules that can report a severity.
type levelGroup struct {
	Severity finding.Severity
	Entries  []levelEntry
}

type levelEntry struct {
	Rule *rules.Rule
	When string
}

func main() {
	const out = "site/docs" // run from the repository root
	log.SetFlags(0)
	generated, err := generate()
	if err != nil {
		log.Fatal(err)
	}
	for name, content := range generated {
		path := filepath.Join(out, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0o644); err != nil { // #nosec G306 -- public website files
			log.Fatal(err)
		}
	}
	log.Printf("site/docs: %d files", len(generated))
}

// generate returns the files of site/docs/, by path relative to it.
func generate() (map[string][]byte, error) {
	if err := rules.Validate(); err != nil {
		return nil, err
	}
	tmpl, err := template.New("").Funcs(template.FuncMap{
		"text":     text,
		"severity": func(s finding.Severity) string { return strings.ToLower(s.String()) },
		"cwe":      cweURL,
		"mas":      rules.MASURL,
		"isLink":   func(s string) bool { return strings.HasPrefix(s, "https://") },
		"lower":    strings.ToLower,
	}).ParseFS(files, "templates/*.html")
	if err != nil {
		return nil, err
	}
	flags, err := scanFlags()
	if err != nil {
		return nil, err
	}
	d := data{Pages: pages, Sections: rules.Sections(), Flags: flags, Levels: levels(rules.Sections()), Counts: counts(rules.Sections())}

	out := map[string][]byte{}
	for _, p := range pages {
		d.Page = p
		var b bytes.Buffer
		if err := tmpl.ExecuteTemplate(&b, p.Template, d); err != nil {
			return nil, fmt.Errorf("%s: %w", p.Template, err)
		}
		name := strings.TrimPrefix(p.Path, "/docs/") + "index.html"
		out[name] = tidy(b.Bytes())
	}
	css, err := files.ReadFile("docs.css")
	if err != nil {
		return nil, err
	}
	out["docs.css"] = css
	return out, nil
}

var reBlankLines = regexp.MustCompile(`\n(?:[ \t]*\n)+`)

// tidy removes the blank lines template actions leave.
func tidy(b []byte) []byte {
	return append(bytes.TrimSpace(reBlankLines.ReplaceAll(b, []byte("\n"))), '\n')
}

// text renders catalog text: `backquotes` become code, blank lines
// separate paragraphs.
func text(s string) template.HTML {
	var b strings.Builder
	for i, para := range strings.Split(s, "\n\n") {
		if i > 0 {
			b.WriteString("</p><p>")
		}
		for j, part := range strings.Split(para, "`") {
			if j%2 == 1 {
				b.WriteString("<code>" + template.HTMLEscapeString(part) + "</code>")
			} else {
				b.WriteString(template.HTMLEscapeString(part))
			}
		}
	}
	return template.HTML(b.String()) // #nosec G203 -- every part is escaped above
}

func cweURL(id string) string {
	return "https://cwe.mitre.org/data/definitions/" + strings.TrimPrefix(id, "CWE-") + ".html"
}

// scanFlags reads the flags of jarsight scan from the command itself.
func scanFlags() ([]flag, error) {
	root := cli.NewRootCommand(cli.BuildInfo{})
	var scan *cobra.Command
	for _, c := range root.Commands() {
		if c.Name() == "scan" {
			scan = c
		}
	}
	if scan == nil {
		return nil, fmt.Errorf("no scan command")
	}
	var out []flag
	scan.Flags().VisitAll(func(f *pflag.Flag) {
		def := f.DefValue
		if def == "[]" || def == "false" {
			def = ""
		}
		out = append(out, flag{Name: f.Name, Short: f.Shorthand, Type: f.Value.Type(), Default: def, Usage: f.Usage})
	})
	return out, nil
}

// levels groups the rules by the severities they can report, the most
// severe first. Imported secret rules are summarized by the template.
func levels(sections []rules.Section) []levelGroup {
	var out []levelGroup
	sevs := slices.Clone(finding.AllSeverities())
	slices.Reverse(sevs)
	for _, sev := range sevs {
		g := levelGroup{Severity: sev}
		for _, s := range sections {
			for i := range s.Rules {
				r := &s.Rules[i]
				if r.Imported {
					continue
				}
				for _, l := range r.Levels {
					if l.Severity == sev {
						g.Entries = append(g.Entries, levelEntry{Rule: r, When: l.When})
					}
				}
			}
		}
		if len(g.Entries) > 0 {
			out = append(out, g)
		}
	}
	return out
}

// counts gives the number of imported rules by severity, and of all rules.
func counts(sections []rules.Section) map[string]int {
	c := map[string]int{}
	for _, s := range sections {
		for _, r := range s.Rules {
			c["all"]++
			if r.Imported {
				c["imported"]++
				c["imported-"+r.Levels[0].Severity.String()]++
			}
		}
	}
	return c
}
