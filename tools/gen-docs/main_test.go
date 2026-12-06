package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/rules"
)

const siteDocs = "../../site/docs"

// TestUpToDate fails when site/docs/ does not match the code.
func TestUpToDate(t *testing.T) {
	generated, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range generated {
		got, err := os.ReadFile(filepath.Join(siteDocs, filepath.FromSlash(name)))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("site/docs/%s is out of date: run go run ./tools/gen-docs", name)
		}
	}
	err = filepath.WalkDir(siteDocs, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(siteDocs, path)
		if _, ok := generated[filepath.ToSlash(rel)]; !ok {
			t.Errorf("site/docs/%s is not generated: remove it", filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

var (
	reInline = regexp.MustCompile(`<script|<style|\sstyle=|\son[a-z]+=`)
	reID     = regexp.MustCompile(`\sid="([^"]+)"`)
	reLink   = regexp.MustCompile(`href="(/[^"]*)"`)
)

// TestPages checks what the Content-Security-Policy of the site and the
// links in the reports need.
func TestPages(t *testing.T) {
	generated, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]map[string]bool{} // page path → anchors
	for _, p := range pages {
		html := string(generated[strings.TrimPrefix(p.Path, "/docs/")+"index.html"])
		if m := reInline.FindString(html); m != "" {
			t.Errorf("%s: %q is blocked by the Content-Security-Policy", p.Path, m)
		}
		ids[p.Path] = map[string]bool{}
		for _, m := range reID.FindAllStringSubmatch(html, -1) {
			if ids[p.Path][m[1]] {
				t.Errorf("%s: duplicate id %q", p.Path, m[1])
			}
			ids[p.Path][m[1]] = true
		}
	}

	// Every rule has the anchor its findings link to.
	for _, s := range rules.Sections() {
		for _, r := range s.Rules {
			url := rules.DocURL(r.ID)
			path, anchor, _ := strings.Cut(strings.TrimPrefix(url, siteURL), "#")
			if !ids[path][anchor] {
				t.Errorf("%s: no anchor for %s", r.ID, url)
			}
		}
	}
	if url := rules.DocURL("JRS-TRACKER-123"); !strings.HasSuffix(url, "#JRS-TRACKER") {
		t.Errorf("tracker URL = %s", url)
	}

	// Links inside the docs point to existing pages and anchors.
	for _, p := range pages {
		html := string(generated[strings.TrimPrefix(p.Path, "/docs/")+"index.html"])
		for _, m := range reLink.FindAllStringSubmatch(html, -1) {
			path, anchor, _ := strings.Cut(m[1], "#")
			if path == "" {
				path = p.Path
			}
			if !strings.HasPrefix(path, "/docs/") {
				continue // the rest of the site
			}
			if path == "/docs/docs.css" {
				continue
			}
			if ids[path] == nil || (anchor != "" && !ids[path][anchor]) {
				t.Errorf("%s: broken link %s", p.Path, m[1])
			}
		}
	}
}

func TestText(t *testing.T) {
	tests := []struct{ in, want string }{
		{"plain", "plain"},
		{"set `a<b` here", "set <code>a&lt;b</code> here"},
		{"one\n\ntwo", "one</p><p>two"},
		{"<script>", "&lt;script&gt;"},
	}
	for _, tt := range tests {
		if got := string(text(tt.in)); got != tt.want {
			t.Errorf("text(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestScanFlags(t *testing.T) {
	flags, err := scanFlags()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]flag{}
	for _, f := range flags {
		names[f.Name] = f
	}
	for _, n := range []string{"format", "output", "severity", "exit-code", "offline", "ignore-rule", "list-components", "show-warnings"} {
		if names[n].Usage == "" {
			t.Errorf("flag --%s missing or undocumented", n)
		}
	}
	if names["format"].Short != "f" || names["format"].Default != "table" {
		t.Errorf("--format = %+v", names["format"])
	}
}
