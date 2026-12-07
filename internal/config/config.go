// Package config reads .jarsight.yaml, the configuration file that keeps
// the options of "jarsight scan" in the repository: the report format and
// threshold, the offline database, and the findings that were reviewed
// and accepted, with why and until when.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"go.yaml.in/yaml/v3"
)

// Names are the file names looked up in the current directory, in order.
var Names = []string{".jarsight.yaml", ".jarsight.yml"}

// maxSize bounds the configuration file.
const maxSize = 1 << 20

// File is the content of a configuration file. Unset fields keep the
// defaults of the scan command; flags given on the command line take
// precedence over the file.
type File struct {
	Format         string   `yaml:"format"`
	Output         string   `yaml:"output"`
	Severity       string   `yaml:"severity"`
	ExitCode       *int     `yaml:"exit-code"`
	Offline        *bool    `yaml:"offline"`
	DBDir          string   `yaml:"db-dir"`
	Mapping        string   `yaml:"mapping"`
	ListComponents *bool    `yaml:"list-components"`
	ShowWarnings   *bool    `yaml:"show-warnings"`
	Ignore         []Ignore `yaml:"ignore"`

	// Path is the file the configuration was read from.
	Path string `yaml:"-"`
}

// Ignore is a reviewed finding left out of reports: a rule, advisory or
// CVE ID, with the reason and an optional expiry date after which it is
// reported again. In the file it is either the ID alone or a mapping
// with id, reason and expires (YYYY-MM-DD).
type Ignore struct {
	ID      string `yaml:"id"`
	Reason  string `yaml:"reason"`
	Expires Date   `yaml:"expires"`
}

// UnmarshalYAML accepts an ID alone or a mapping.
func (ig *Ignore) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		ig.ID = n.Value
		return nil
	}
	type plain Ignore
	var p plain
	if err := decodeStrict(n, &p); err != nil {
		return err
	}
	*ig = Ignore(p)
	if ig.ID == "" {
		return fmt.Errorf("line %d: ignore entry without id", n.Line)
	}
	return nil
}

// Expired reports whether the entry no longer applies on day now.
func (ig *Ignore) Expired(now time.Time) bool {
	if ig.Expires.IsZero() {
		return false
	}
	y, m, d := now.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC).After(ig.Expires.Time)
}

// Date is a calendar day, written YYYY-MM-DD.
type Date struct{ time.Time }

// UnmarshalYAML parses YYYY-MM-DD.
func (d *Date) UnmarshalYAML(n *yaml.Node) error {
	t, err := time.Parse(time.DateOnly, n.Value)
	if err != nil {
		return fmt.Errorf("line %d: invalid date %q (expected YYYY-MM-DD)", n.Line, n.Value)
	}
	d.Time = t
	return nil
}

// decodeStrict decodes a node, rejecting unknown keys so that a typo
// does not silently drop an option.
func decodeStrict(n *yaml.Node, v any) error {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	if err := enc.Encode(n); err != nil {
		return err
	}
	dec := yaml.NewDecoder(&buf)
	dec.KnownFields(true)
	return dec.Decode(v)
}

// Load reads a configuration file. Relative paths in it (output,
// db-dir, mapping) are relative to the file's directory.
func Load(path string) (*File, error) {
	f, err := os.Open(path) // #nosec G304 -- path chosen by the user
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSize {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, maxSize)
	}
	var c File
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	dir := filepath.Dir(path)
	for _, p := range []*string{&c.Output, &c.DBDir, &c.Mapping} {
		if *p != "" && *p != "-" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	c.Path = path
	return &c, nil
}

// Find returns the configuration file in dir, "" if there is none.
func Find(dir string) string {
	for _, name := range Names {
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			return p
		}
	}
	return ""
}
