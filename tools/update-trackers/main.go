// Command update-trackers refreshes the tracker data files in data/:
//
//   - data/exodus-trackers.json from the Exodus Privacy ETIP database
//     (ODbL 1.0 / DbCL 1.0): tracker names, code and network signatures;
//   - data/tweasel-trackers.json from tweasel's TrackHAR adapters (CC0):
//     which kinds of data each tracker is known to transmit.
//
// It is run by maintainers before a release, never during a scan: Exodus
// asks that end-user products do not query its API in production.
//
//	go run ./tools/update-trackers
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	exodusAPI     = "https://reports.exodus-privacy.eu.org/api/trackers"
	trackharTree  = "https://api.github.com/repos/tweaselORG/TrackHAR/git/trees/main?recursive=1"
	trackharRaw   = "https://raw.githubusercontent.com/tweaselORG/TrackHAR/main/"
	trackharI18n  = trackharRaw + "i18n/en.json"
	userAgent     = "jarsight-update-trackers (+https://github.com/jarsight/jarsight)"
	maxDownload   = 32 << 20
	requestTimout = 60 * time.Second
)

// ExodusFile is the format of data/exodus-trackers.json.
type ExodusFile struct {
	Source      string          `json:"source"`
	License     string          `json:"license"`
	Attribution string          `json:"attribution"`
	Retrieved   string          `json:"retrieved"`
	Trackers    []ExodusTracker `json:"trackers"`
}

// ExodusTracker is one tracker of the Exodus database.
type ExodusTracker struct {
	ID         int      `json:"id"`
	Name       string   `json:"name"`
	Website    string   `json:"website,omitempty"`
	Categories []string `json:"categories,omitempty"`
	// CodeSignatures are class name substrings (Java package prefixes).
	CodeSignatures []string `json:"code_signatures"`
	// NetworkSignature is a regular expression over host names.
	NetworkSignature string `json:"network_signature,omitempty"`
}

// TweaselFile is the format of data/tweasel-trackers.json.
type TweaselFile struct {
	Source    string `json:"source"`
	License   string `json:"license"`
	Retrieved string `json:"retrieved"`
	// Labels maps the data types used below to TrackHAR's English names.
	Labels   map[string]string `json:"labels"`
	Trackers []TweaselTracker  `json:"trackers"`
}

// TweaselTracker summarizes a TrackHAR adapter file.
type TweaselTracker struct {
	Slug     string `json:"slug"`
	Name     string `json:"name"`
	ExodusID int    `json:"exodus_id,omitempty"`
	// DataTypes are TrackHAR property names, e.g. "advertisingId".
	DataTypes []string `json:"data_types"`
}

func main() {
	out := flag.String("out", "data", "output directory")
	flag.Parse()
	ctx := context.Background()
	today := time.Now().UTC().Format("2006-01-02")

	exodus, err := fetchExodus(ctx, today)
	if err != nil {
		log.Fatalf("exodus: %v", err)
	}
	if err := writeJSON(filepath.Join(*out, "exodus-trackers.json"), exodus); err != nil {
		log.Fatal(err)
	}
	log.Printf("exodus: %d trackers", len(exodus.Trackers))

	tweasel, err := fetchTweasel(ctx, today)
	if err != nil {
		log.Fatalf("tweasel: %v", err)
	}
	if err := writeJSON(filepath.Join(*out, "tweasel-trackers.json"), tweasel); err != nil {
		log.Fatal(err)
	}
	log.Printf("tweasel: %d trackers", len(tweasel.Trackers))
}

func get(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimout)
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

func fetchExodus(ctx context.Context, today string) (*ExodusFile, error) {
	body, err := get(ctx, exodusAPI)
	if err != nil {
		return nil, err
	}
	trackers, err := parseExodus(body)
	if err != nil {
		return nil, err
	}
	return &ExodusFile{
		Source:  "Exodus Privacy ETIP (" + exodusAPI + ")",
		License: "ODbL-1.0 (database), DbCL-1.0 (contents): https://opendatacommons.org/licenses/odbl/1-0/",
		Attribution: "Tracker signatures from the Exodus Privacy tracker database (https://reports.exodus-privacy.eu.org), " +
			"made available under the Open Database License.",
		Retrieved: today,
		Trackers:  trackers,
	}, nil
}

// parseExodus converts the Exodus API response into the stored format,
// splitting code signatures and sorting everything for stable diffs.
func parseExodus(body []byte) ([]ExodusTracker, error) {
	var resp struct {
		Trackers map[string]struct {
			ID               int      `json:"id"`
			Name             string   `json:"name"`
			Website          string   `json:"website"`
			Categories       []string `json:"categories"`
			CodeSignature    string   `json:"code_signature"`
			NetworkSignature string   `json:"network_signature"`
		} `json:"trackers"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	var out []ExodusTracker
	for _, t := range resp.Trackers {
		var sigs []string
		for s := range strings.SplitSeq(t.CodeSignature, "|") {
			if s = strings.TrimSpace(s); s != "" && !slices.Contains(sigs, s) {
				sigs = append(sigs, s)
			}
		}
		if len(sigs) == 0 {
			continue // only network signatures: useless for static analysis
		}
		slices.Sort(sigs)
		cats := slices.Clone(t.Categories)
		slices.Sort(cats)
		out = append(out, ExodusTracker{
			ID: t.ID, Name: strings.TrimSpace(t.Name), Website: t.Website, Categories: cats,
			CodeSignatures: sigs, NetworkSignature: t.NetworkSignature,
		})
	}
	if len(out) == 0 {
		return nil, errors.New("no trackers with code signatures")
	}
	slices.SortFunc(out, func(a, b ExodusTracker) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

func fetchTweasel(ctx context.Context, today string) (*TweaselFile, error) {
	i18n, err := get(ctx, trackharI18n)
	if err != nil {
		return nil, err
	}
	var names struct {
		Properties map[string]string `json:"properties"`
	}
	if err := json.Unmarshal(i18n, &names); err != nil {
		return nil, fmt.Errorf("i18n: %w", err)
	}
	if len(names.Properties) == 0 {
		return nil, errors.New("i18n: no property names")
	}

	body, err := get(ctx, trackharTree)
	if err != nil {
		return nil, err
	}
	var tree struct {
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"tree"`
	}
	if err := json.Unmarshal(body, &tree); err != nil {
		return nil, err
	}
	var trackers []TweaselTracker
	for _, e := range tree.Tree {
		if e.Type != "blob" || !strings.HasPrefix(e.Path, "src/adapters/") || strings.Contains(e.Path[len("src/adapters/"):], "/") || !strings.HasSuffix(e.Path, ".ts") {
			continue
		}
		src, err := get(ctx, trackharRaw+e.Path)
		if err != nil {
			return nil, err
		}
		t, ok := parseAdapter(string(src), names.Properties)
		if !ok {
			log.Printf("tweasel: %s: no tracker definition found; skipped", e.Path)
			continue
		}
		trackers = append(trackers, t)
	}
	slices.SortFunc(trackers, func(a, b TweaselTracker) int { return cmp.Compare(a.Slug, b.Slug) })
	labels := map[string]string{}
	for _, t := range trackers {
		for _, d := range t.DataTypes {
			labels[d] = names.Properties[d]
		}
	}
	return &TweaselFile{
		Source:    "tweasel TrackHAR adapters (https://github.com/tweaselORG/TrackHAR)",
		License:   "CC0-1.0",
		Retrieved: today,
		Labels:    labels,
		Trackers:  trackers,
	}, nil
}

var (
	reSlug     = regexp.MustCompile(`(?m)^\s*slug:\s*'([^']+)'`)
	reName     = regexp.MustCompile(`(?m)^\s*name:\s*'([^']+)'`)
	reExodusID = regexp.MustCompile(`(?m)^\s*exodusId:\s*(\d+)`)
	// Data paths are declared as "<property>: [" or "<property>: {" keys.
	reDataType = regexp.MustCompile(`\b([a-z][A-Za-z0-9]+)\s*:\s*[\[{]`)
)

// parseAdapter extracts the tracker metadata and the kinds of data from a
// TrackHAR adapter written in TypeScript. It reads the declarations with
// regular expressions and keeps only keys that are TrackHAR property names
// (from its i18n file); adapters without a tracker definition are skipped.
func parseAdapter(src string, properties map[string]string) (TweaselTracker, bool) {
	slug := reSlug.FindStringSubmatch(src)
	name := reName.FindStringSubmatch(src)
	if slug == nil || name == nil {
		return TweaselTracker{}, false
	}
	t := TweaselTracker{Slug: slug[1], Name: name[1]}
	if m := reExodusID.FindStringSubmatch(src); m != nil {
		t.ExodusID, _ = strconv.Atoi(m[1])
	}
	for _, m := range reDataType.FindAllStringSubmatch(src, -1) {
		if _, known := properties[m[1]]; known && !slices.Contains(t.DataTypes, m[1]) {
			t.DataTypes = append(t.DataTypes, m[1])
		}
	}
	slices.Sort(t.DataTypes)
	return t, true
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644) // #nosec G306 -- data file meant to be committed
}
