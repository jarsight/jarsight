package inventory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/jarsight/jarsight/data"
	"github.com/jarsight/jarsight/internal/finding"
)

// MethodDEXPackage is the evidence method of libraries recognized by the
// packages of their classes, without a version.
const MethodDEXPackage = "dex-package"

// defaultMinClasses is the number of classes a library must have in the
// app to be reported, unless its rule says otherwise.
const defaultMinClasses = 3

// packageRule recognizes a library by the Java packages of its classes.
type packageRule struct {
	Group      string   `json:"group"`
	Name       string   `json:"name"`
	Packages   []string `json:"packages"`
	MinClasses int      `json:"minClasses,omitempty"`
	Note       string   `json:"note,omitempty"`
	Verified   string   `json:"verified"`
}

type packageRuleFile struct {
	Schema    int            `json:"schema"`
	About     string         `json:"about"`
	Libraries []*packageRule `json:"libraries"`
}

var rePackage = regexp.MustCompile(`^[a-z_][a-z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)*$`)

// packageMatcher maps package prefixes in DEX descriptor form
// ("com/bumptech/glide/") to rules.
type packageMatcher struct {
	rules    []*packageRule
	prefixes map[string]int // prefix -> rule index
	maxDepth int            // most slashes in a prefix
}

func loadPackageRules(b []byte) (*packageMatcher, error) {
	var f packageRuleFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, err
	}
	if f.Schema != 1 {
		return nil, fmt.Errorf("unsupported schema %d", f.Schema)
	}
	m := &packageMatcher{rules: f.Libraries, prefixes: map[string]int{}}
	seen := map[string]bool{}
	for i, r := range f.Libraries {
		id := r.Group + ":" + r.Name
		switch {
		case r.Group == "" || r.Name == "":
			return nil, fmt.Errorf("library %d: group and name are required", i+1)
		case seen[id]:
			return nil, fmt.Errorf("%s: duplicate library", id)
		case r.Verified == "":
			return nil, fmt.Errorf("%s: verified is required", id)
		case len(r.Packages) == 0:
			return nil, fmt.Errorf("%s: no packages", id)
		case r.MinClasses < 0:
			return nil, fmt.Errorf("%s: negative minClasses", id)
		}
		seen[id] = true
		for _, p := range r.Packages {
			if !rePackage.MatchString(p) || !strings.Contains(p, ".") && len(p) < 4 {
				return nil, fmt.Errorf("%s: invalid package %q", id, p)
			}
			key := strings.ReplaceAll(p, ".", "/") + "/"
			if _, dup := m.prefixes[key]; dup {
				return nil, fmt.Errorf("%s: package %s already belongs to another library", id, p)
			}
			m.prefixes[key] = i
			m.maxDepth = max(m.maxDepth, strings.Count(key, "/"))
		}
	}
	return m, nil
}

var defaultPackageRules = sync.OnceValue(func() *packageMatcher {
	m, err := loadPackageRules(data.LibraryPackages)
	if err != nil {
		panic(fmt.Sprintf("embedded library-packages.json: %v", err))
	}
	return m
})

// match returns the rule of the most specific package containing the
// class with the given descriptor ("Lcom/bumptech/glide/Glide;").
func (m *packageMatcher) match(desc []byte) (int, bool) {
	if len(desc) < 3 || desc[0] != 'L' {
		return 0, false
	}
	name := desc[1:]
	// Slash positions, deepest last; only the first maxDepth matter.
	var cuts [16]int
	n := 0
	for i, b := range name {
		if b == '/' {
			if n == len(cuts) || n == m.maxDepth {
				break
			}
			cuts[n] = i
			n++
		}
	}
	for j := n - 1; j >= 0; j-- {
		if i, ok := m.prefixes[string(name[:cuts[j]+1])]; ok {
			return i, true
		}
	}
	return 0, false
}

// packageCounter counts, per rule, the classes found in each DEX file.
type packageCounter struct {
	m      *packageMatcher
	counts []int
	// files lists, per rule, the DEX files where its classes were seen.
	files [][]string
}

func newPackageCounter(m *packageMatcher) *packageCounter {
	return &packageCounter{m: m, counts: make([]int, len(m.rules)), files: make([][]string, len(m.rules))}
}

func (pc *packageCounter) feed(desc []byte, file string) {
	i, ok := pc.m.match(desc)
	if !ok {
		return
	}
	pc.counts[i]++
	if fs := pc.files[i]; len(fs) == 0 || fs[len(fs)-1] != file {
		pc.files[i] = append(fs, file)
	}
}

// add reports the libraries with enough classes, without a version.
func (pc *packageCounter) add(c *collector) {
	for i, r := range pc.m.rules {
		minClasses := r.MinClasses
		if minClasses == 0 {
			minClasses = defaultMinClasses
		}
		if pc.counts[i] < minClasses {
			continue
		}
		for _, f := range pc.files[i] {
			c.add(r.Group, r.Name, "", MethodDEXPackage, f, finding.ConfidenceMedium)
		}
	}
}
