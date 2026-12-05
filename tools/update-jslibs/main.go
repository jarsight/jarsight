// Command update-jslibs refreshes data/retire-jslibs.json from the
// Retire.js repository (Apache-2.0): how to recognize JavaScript libraries
// and their versions in a file, and which versions are vulnerable.
//
// It keeps only what jarsight uses (file name and file content patterns,
// vulnerable version ranges and identifiers) and drops patterns that Go's
// regular expressions cannot compile (look-arounds, back-references).
// It is run by maintainers before a release, never during a scan.
//
//	go run ./tools/update-jslibs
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
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	retireRepository = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-master.json"
	userAgent        = "jarsight-update-jslibs (+https://github.com/jarsight/jarsight)"
	maxDownload      = 32 << 20
	requestTimeout   = 60 * time.Second
	maxInfo          = 3
)

// VersionPlaceholder is the marker Retire.js patterns use for the version;
// jarsight replaces it with VersionPattern.
const VersionPlaceholder = "§§version§§"

// VersionPattern is Retire.js's version regular expression.
const VersionPattern = `[0-9][0-9.a-z_\-]+`

// File is the format of data/retire-jslibs.json.
type File struct {
	Source      string    `json:"source"`
	License     string    `json:"license"`
	Attribution string    `json:"attribution"`
	Retrieved   string    `json:"retrieved"`
	Libraries   []Library `json:"libraries"`
}

// Library is one JavaScript library.
type Library struct {
	Name string `json:"name"`
	// NPM is the npm package name, when there is one.
	NPM string `json:"npm,omitempty"`
	// Filename and Filecontent are regular expressions in which
	// VersionPlaceholder captures the version.
	Filename        []string        `json:"filename,omitempty"`
	Filecontent     []string        `json:"filecontent,omitempty"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
}

// Vulnerability is a vulnerable version range of a library.
type Vulnerability struct {
	// ID is the GitHub advisory, CVE or Retire.js identifier.
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Severity string   `json:"severity"`
	Summary  string   `json:"summary,omitempty"`
	CWE      []string `json:"cwe,omitempty"`
	Info     []string `json:"info,omitempty"`
	Ranges   []Range  `json:"ranges"`
}

// Range is a version range: at or above AtOrAbove (if set) and below
// Below (if set), except Excludes.
type Range struct {
	AtOrAbove string   `json:"at_or_above,omitempty"`
	Below     string   `json:"below,omitempty"`
	Excludes  []string `json:"excludes,omitempty"`
}

// retire mirrors the parts of jsrepository-master.json used here.
type retire struct {
	NPMName    string `json:"npmname"`
	Extractors struct {
		Filename    []string `json:"filename"`
		Filecontent []string `json:"filecontent"`
	} `json:"extractors"`
	Vulnerabilities []struct {
		Ranges []struct {
			AtOrAbove string   `json:"atOrAbove"`
			Below     string   `json:"below"`
			Excludes  []string `json:"excludes"`
		} `json:"ranges"`
		Identifiers struct {
			CVE      []string `json:"CVE"`
			GithubID string   `json:"githubID"`
			RetID    string   `json:"retid"`
			Summary  string   `json:"summary"`
		} `json:"identifiers"`
		Severity string   `json:"severity"`
		Summary  string   `json:"summary"`
		CWE      []string `json:"cwe"`
		Info     []string `json:"info"`
	} `json:"vulnerabilities"`
}

// skip lists Retire.js entries that are not real libraries.
var skip = map[string]bool{"retire-example": true, "dont check": true}

var reNPMName = regexp.MustCompile(`^(@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$`)

func main() {
	out := flag.String("out", "data", "output directory")
	flag.Parse()
	body, err := get(context.Background(), retireRepository)
	if err != nil {
		log.Fatal(err)
	}
	f, dropped, err := convert(body, time.Now().UTC().Format("2006-01-02"))
	if err != nil {
		log.Fatal(err)
	}
	if err := writeJSON(filepath.Join(*out, "retire-jslibs.json"), f); err != nil {
		log.Fatal(err)
	}
	log.Printf("retire.js: %d libraries; %d patterns dropped (not supported by Go regexp)", len(f.Libraries), dropped)
}

func convert(body []byte, today string) (*File, int, error) {
	var repo map[string]retire
	if err := json.Unmarshal(body, &repo); err != nil {
		return nil, 0, fmt.Errorf("parse Retire.js repository: %w", err)
	}
	f := &File{
		Source:      "https://github.com/RetireJS/retire.js (repository/jsrepository-master.json)",
		License:     "Apache-2.0",
		Attribution: "Retire.js, Copyright 2018 Erlend Oftedal",
		Retrieved:   today,
	}
	dropped := 0
	for name, r := range repo {
		if skip[name] {
			continue
		}
		lib := Library{Name: name, NPM: npmName(name, r.NPMName), Vulnerabilities: []Vulnerability{}}
		var n int
		lib.Filename, n = compilable(r.Extractors.Filename)
		dropped += n
		lib.Filecontent, n = compilable(r.Extractors.Filecontent)
		dropped += n
		if len(lib.Filename) == 0 && len(lib.Filecontent) == 0 {
			continue
		}
		for _, v := range r.Vulnerabilities {
			vuln := Vulnerability{
				Severity: strings.ToUpper(v.Severity),
				Summary:  cmp.Or(v.Summary, v.Identifiers.Summary),
				CWE:      v.CWE,
			}
			ids := slices.Clone(v.Identifiers.CVE)
			if v.Identifiers.GithubID != "" {
				ids = append([]string{v.Identifiers.GithubID}, ids...)
			}
			if v.Identifiers.RetID != "" {
				ids = append(ids, "RETIRE-"+v.Identifiers.RetID)
			}
			if len(ids) == 0 {
				continue // no stable identifier to report it under
			}
			vuln.ID, vuln.Aliases = ids[0], ids[1:]
			for _, u := range v.Info {
				if strings.HasPrefix(u, "https://") && len(vuln.Info) < maxInfo {
					vuln.Info = append(vuln.Info, u)
				}
			}
			for _, r := range v.Ranges {
				vuln.Ranges = append(vuln.Ranges, Range{AtOrAbove: r.AtOrAbove, Below: r.Below, Excludes: r.Excludes})
			}
			if len(vuln.Ranges) > 0 {
				lib.Vulnerabilities = append(lib.Vulnerabilities, vuln)
			}
		}
		f.Libraries = append(f.Libraries, lib)
	}
	slices.SortFunc(f.Libraries, func(a, b Library) int { return cmp.Compare(a.Name, b.Name) })
	return f, dropped, nil
}

// npmName returns the npm package of a Retire.js library: its npmname, or
// its own name when that is a valid npm name.
func npmName(name, npm string) string {
	if npm != "" {
		return npm
	}
	if reNPMName.MatchString(name) {
		return name
	}
	return ""
}

// compilable returns the patterns Go can compile once the version
// placeholder is replaced, and how many it dropped.
func compilable(patterns []string) ([]string, int) {
	var out []string
	for _, p := range patterns {
		if !strings.Contains(p, VersionPlaceholder) {
			continue
		}
		if _, err := regexp.Compile(strings.ReplaceAll(p, VersionPlaceholder, VersionPattern)); err != nil {
			continue
		}
		out = append(out, p)
	}
	return out, len(patterns) - len(out)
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

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644) // #nosec G306 -- data file meant to be committed
}
