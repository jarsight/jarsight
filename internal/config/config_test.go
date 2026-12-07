package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, ".jarsight.yaml", `
format: sarif
output: reports/jarsight.sarif
severity: high
exit-code: 1
offline: true
db-dir: /abs/db
mapping: build/mapping.txt
ignore:
  - JRS-MANIFEST-008
  - id: CVE-2021-0341
    reason: not reachable, see ticket 42
    expires: 2027-03-01
`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Format != "sarif" || c.Severity != "high" || *c.ExitCode != 1 || !*c.Offline || c.ListComponents != nil {
		t.Errorf("config = %+v", c)
	}
	// Relative paths are relative to the file.
	if c.Output != filepath.Join(dir, "reports/jarsight.sarif") || c.Mapping != filepath.Join(dir, "build/mapping.txt") || c.DBDir != "/abs/db" {
		t.Errorf("paths = %q %q %q", c.Output, c.Mapping, c.DBDir)
	}
	if len(c.Ignore) != 2 || c.Ignore[0].ID != "JRS-MANIFEST-008" || c.Ignore[1].ID != "CVE-2021-0341" ||
		c.Ignore[1].Reason == "" || c.Ignore[1].Expires.Format(time.DateOnly) != "2027-03-01" {
		t.Errorf("ignore = %+v", c.Ignore)
	}
}

func TestLoadErrors(t *testing.T) {
	tests := []struct{ name, content, want string }{
		{"unknown key", "formt: json\n", "formt"},
		{"unknown ignore key", "ignore:\n  - id: X-1\n    reson: typo\n", "reson"},
		{"ignore without id", "ignore:\n  - reason: why\n", "without id"},
		{"bad date", "ignore:\n  - id: X-1\n    expires: 01/03/2027\n", "YYYY-MM-DD"},
		{"wrong type", "exit-code: high\n", "into int"},
		{"too large", "format: json\n" + strings.Repeat("#", maxSize), "larger"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(write(t, t.TempDir(), "c.yaml", tt.content))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
		})
	}
	if c, err := Load(write(t, t.TempDir(), "empty.yaml", "")); err != nil || c.Format != "" {
		t.Errorf("empty file: %+v, %v", c, err)
	}
}

func TestExpired(t *testing.T) {
	ig := Ignore{ID: "X-1", Expires: Date{time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)}}
	tests := []struct {
		now  time.Time
		want bool
	}{
		{time.Date(2027, 2, 28, 23, 0, 0, 0, time.UTC), false},
		{time.Date(2027, 3, 1, 23, 59, 0, 0, time.UTC), false}, // valid through the whole day
		{time.Date(2027, 3, 2, 0, 0, 0, 0, time.UTC), true},
	}
	for _, tt := range tests {
		if got := ig.Expired(tt.now); got != tt.want {
			t.Errorf("Expired(%v) = %v, want %v", tt.now, got, tt.want)
		}
	}
	if (&Ignore{ID: "X-1"}).Expired(time.Now()) {
		t.Error("entry without date expired")
	}
}

func TestFind(t *testing.T) {
	dir := t.TempDir()
	if Find(dir) != "" {
		t.Error("found a file in an empty directory")
	}
	write(t, dir, ".jarsight.yml", "")
	if got := Find(dir); filepath.Base(got) != ".jarsight.yml" {
		t.Errorf("Find = %q", got)
	}
	write(t, dir, ".jarsight.yaml", "")
	if got := Find(dir); filepath.Base(got) != ".jarsight.yaml" {
		t.Errorf("Find prefers %q", got)
	}
}
