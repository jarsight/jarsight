package vuln

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5" // #nosec G501 -- only to compare with the MD5 that Google Cloud Storage publishes, not for security
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/google/osv-scalibr/semantic"

	"github.com/jarsight/jarsight/internal/finding"
)

// The offline database is a local copy of the OSV.dev data of the
// ecosystems Jarsight looks up (Maven, npm), downloaded by
// "jarsight db update" and used by scans run with --offline. It is kept
// on the user's machine, never bundled with Jarsight.

// DefaultExportURL serves OSV.dev's data, one all.zip per ecosystem
// (https://google.github.io/osv.dev/data/).
const DefaultExportURL = "https://osv-vulnerabilities.storage.googleapis.com"

const (
	// dbSchema is the format of the database. Each ecosystem's index is a
	// gzipped file of lines "<package name>\t<OSV record as JSON>\n", one
	// per package a record affects, so that scans decode only the records
	// of the packages they look up.
	dbSchema     = 1
	metadataFile = "metadata.json"
	// maxExport bounds a downloaded all.zip (npm's is about 250 MB).
	maxExport = 1 << 30
	// maxRecord bounds one record in the archive.
	maxRecord = 4 << 20
	// maxLine bounds a line of an index.
	maxLine = maxRecord + 4096
	// maxIndex bounds an index once decompressed (npm's is about 250 MB).
	maxIndex = 4 << 30
)

// StaleAfter is the age after which scans warn that the offline database
// should be updated.
const StaleAfter = 7 * 24 * time.Hour

// DBEcosystems are the ecosystems the offline database can hold: Maven for
// Android libraries, npm for Cordova plugins.
var DBEcosystems = []string{"Maven", "npm"}

// ErrNoDB is returned by OpenDB when the directory holds no database.
var ErrNoDB = errors.New("no offline vulnerability database")

// DefaultDBDir returns $JARSIGHT_CACHE_DIR/db, or jarsight/db under the user
// cache directory, or "" if neither is available.
func DefaultDBDir() string {
	if d := os.Getenv("JARSIGHT_CACHE_DIR"); d != "" {
		return filepath.Join(d, "db")
	}
	d, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(d, "jarsight", "db")
}

// DBInfo describes an offline database.
type DBInfo struct {
	Schema     int                    `json:"schema"`
	Ecosystems map[string]DBEcosystem `json:"ecosystems"`
}

// DBEcosystem describes the data of one ecosystem.
type DBEcosystem struct {
	Source string `json:"source"`
	// Published is when OSV.dev last updated the export.
	Published time.Time `json:"published"`
	// Downloaded is when "jarsight db update" fetched it.
	Downloaded time.Time `json:"downloaded"`
	Records    int       `json:"records"`
	// SHA256 is the hash of the index file, checked when it is loaded.
	SHA256 string `json:"sha256"`
}

// Oldest returns the earliest download time of the ecosystems.
func (i *DBInfo) Oldest() time.Time {
	var t time.Time
	for _, e := range i.Ecosystems {
		if t.IsZero() || e.Downloaded.Before(t) {
			t = e.Downloaded
		}
	}
	return t
}

func indexFile(eco string) string { return eco + ".json.gz" }

// UpdateOptions configures a database update.
type UpdateOptions struct {
	// BaseURL defaults to DefaultExportURL.
	BaseURL string
	// HTTPClient defaults to a client with a 10 min timeout.
	HTTPClient *http.Client
	// UserAgent defaults to "jarsight".
	UserAgent string
	// Now defaults to time.Now.
	Now func() time.Time
}

// UpdateDB downloads the data of the given ecosystems into dir, replacing
// what was there for them and keeping the other ecosystems.
func UpdateDB(ctx context.Context, dir string, ecosystems []string, opts UpdateOptions) (*DBInfo, error) {
	if dir == "" {
		return nil, errors.New("no database directory")
	}
	for _, eco := range ecosystems {
		if !slices.Contains(DBEcosystems, eco) {
			return nil, fmt.Errorf("unsupported ecosystem %q (supported: %s)", eco, strings.Join(DBEcosystems, ", "))
		}
	}
	if opts.BaseURL == "" {
		opts.BaseURL = DefaultExportURL
	}
	opts.BaseURL = strings.TrimRight(opts.BaseURL, "/")
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 10 * time.Minute}
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "jarsight"
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	info, err := readInfo(dir)
	switch {
	case errors.Is(err, ErrNoDB):
		info = &DBInfo{Schema: dbSchema, Ecosystems: map[string]DBEcosystem{}}
	case err != nil:
		// A damaged or older database is replaced.
		info = &DBInfo{Schema: dbSchema, Ecosystems: map[string]DBEcosystem{}}
	}
	for _, eco := range ecosystems {
		e, err := updateEcosystem(ctx, dir, eco, opts)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", eco, err)
		}
		info.Ecosystems[eco] = *e
	}
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeAtomic(dir, metadataFile, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	}); err != nil {
		return nil, err
	}
	return info, nil
}

func updateEcosystem(ctx context.Context, dir, eco string, opts UpdateOptions) (*DBEcosystem, error) {
	src := opts.BaseURL + "/" + eco + "/all.zip"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", opts.UserAgent)
	resp, err := opts.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", src, resp.Status)
	}
	if resp.ContentLength > maxExport {
		return nil, fmt.Errorf("GET %s: %d bytes, more than the %d allowed", src, resp.ContentLength, maxExport)
	}

	tmp, err := os.CreateTemp(dir, "download-*")
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	sum := md5.New() // #nosec G401 -- integrity check against the published MD5, see above
	n, err := io.Copy(io.MultiWriter(tmp, sum), io.LimitReader(resp.Body, maxExport+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", src, err)
	}
	if n > maxExport {
		return nil, fmt.Errorf("GET %s: more than %d bytes", src, maxExport)
	}
	if resp.ContentLength >= 0 && n != resp.ContentLength {
		return nil, fmt.Errorf("GET %s: got %d of %d bytes", src, n, resp.ContentLength)
	}
	// Google Cloud Storage publishes the MD5 of the object; mirrors may not.
	if want := gcsMD5(resp.Header); want != "" && want != base64.StdEncoding.EncodeToString(sum.Sum(nil)) {
		return nil, fmt.Errorf("GET %s: download corrupted (MD5 does not match)", src)
	}

	hash := sha256.New()
	var records int
	if err := writeAtomic(dir, indexFile(eco), func(w io.Writer) error {
		gz := gzip.NewWriter(io.MultiWriter(w, hash))
		var err error
		if records, err = writeIndex(gz, tmp, n, eco); err != nil {
			return fmt.Errorf("%s: %w", src, err)
		}
		return gz.Close()
	}); err != nil {
		return nil, err
	}
	published, _ := http.ParseTime(resp.Header.Get("Last-Modified"))
	return &DBEcosystem{
		Source:     src,
		Published:  published.UTC(),
		Downloaded: opts.Now().UTC().Truncate(time.Second),
		Records:    records,
		SHA256:     hex.EncodeToString(hash.Sum(nil)),
	}, nil
}

// gcsMD5 returns the base64 MD5 in an x-goog-hash header, "" if none.
func gcsMD5(h http.Header) string {
	for _, v := range h.Values("X-Goog-Hash") {
		for part := range strings.SplitSeq(v, ",") {
			if md, ok := strings.CutPrefix(strings.TrimSpace(part), "md5="); ok {
				return md
			}
		}
	}
	return ""
}

// writeIndex writes the index lines of the records of an all.zip:
// records that are not withdrawn, with only their entries for eco. It
// returns how many records it wrote.
func writeIndex(w io.Writer, r io.ReaderAt, size int64, eco string) (int, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return 0, err
	}
	bw := bufio.NewWriter(w)
	n := 0
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".json") || f.FileInfo().IsDir() {
			continue
		}
		v, err := readRecord(f)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", f.Name, err)
		}
		if v.ID == "" || v.Withdrawn != "" {
			continue
		}
		v.Affected = slices.DeleteFunc(v.Affected, func(a osvAffected) bool { return a.Package.Ecosystem != eco })
		var names []string
		for _, a := range v.Affected {
			name := a.Package.Name
			if name != "" && !strings.ContainsAny(name, "\t\n") && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			continue
		}
		data, err := json.Marshal(v)
		if err != nil {
			return 0, err
		}
		for _, name := range names {
			if _, err := fmt.Fprintf(bw, "%s\t%s\n", name, data); err != nil {
				return 0, err
			}
		}
		n++
	}
	if n == 0 {
		return 0, errors.New("no records")
	}
	return n, bw.Flush()
}

func readRecord(f *zip.File) (*osvVuln, error) {
	if f.UncompressedSize64 > maxRecord {
		return nil, fmt.Errorf("record larger than %d bytes", maxRecord)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxRecord+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRecord {
		return nil, fmt.Errorf("record larger than %d bytes", maxRecord)
	}
	var v osvVuln
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// writeAtomic writes dir/name through a temporary file, so that readers
// never see a partial file.
func writeAtomic(dir, name string, write func(io.Writer) error) error {
	tmp, err := os.CreateTemp(dir, "tmp-*")
	if err != nil {
		return err
	}
	werr := write(tmp)
	cerr := tmp.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), filepath.Join(dir, name))
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
	}
	return werr
}

func readInfo(dir string) (*DBInfo, error) {
	data, err := os.ReadFile(filepath.Join(dir, metadataFile)) // #nosec G304 -- directory chosen by the user
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoDB
	}
	if err != nil {
		return nil, err
	}
	var info DBInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, fmt.Errorf("%s: %w", metadataFile, err)
	}
	if info.Schema != dbSchema {
		return nil, fmt.Errorf("database format %d is not supported by this version of Jarsight", info.Schema)
	}
	if len(info.Ecosystems) == 0 {
		return nil, ErrNoDB
	}
	return &info, nil
}

// DB is an opened offline database.
type DB struct {
	Dir  string
	Info DBInfo
}

// OpenDB opens the database in dir. It returns ErrNoDB if there is none.
func OpenDB(dir string) (*DB, error) {
	if dir == "" {
		return nil, ErrNoDB
	}
	info, err := readInfo(dir)
	if err != nil {
		return nil, err
	}
	return &DB{Dir: dir, Info: *info}, nil
}

// records returns the records of an ecosystem that affect the given
// packages, by name, reading the index once and checking it against the
// metadata. It returns nil if the database has no data for eco.
func (db *DB) records(eco string, names map[string]bool) (map[string][]*osvVuln, error) {
	meta, ok := db.Info.Ecosystems[eco]
	if !ok {
		return nil, nil
	}
	f, err := os.Open(filepath.Join(db.Dir, indexFile(eco))) // #nosec G304 -- directory chosen by the user
	if err != nil {
		return nil, err
	}
	defer f.Close()
	hash := sha256.New()
	gz, err := gzip.NewReader(io.TeeReader(f, hash))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", indexFile(eco), err)
	}
	data := &io.LimitedReader{R: gz, N: maxIndex}
	out := map[string][]*osvVuln{}
	sc := bufio.NewScanner(data)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	for sc.Scan() {
		name, rec, ok := bytes.Cut(sc.Bytes(), []byte{'\t'})
		if !ok || !names[string(name)] {
			continue
		}
		var v osvVuln
		if err := json.Unmarshal(rec, &v); err != nil {
			return nil, fmt.Errorf("%s: %w", indexFile(eco), err)
		}
		out[string(name)] = append(out[string(name)], &v)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", indexFile(eco), err)
	}
	// Read to the end of the file so that the whole of it is hashed.
	if _, err := io.Copy(io.Discard, data); err != nil {
		return nil, err
	}
	if data.N <= 0 {
		return nil, fmt.Errorf("%s: larger than %d bytes", indexFile(eco), int64(maxIndex))
	}
	if _, err := io.Copy(hash, f); err != nil {
		return nil, err
	}
	if hex.EncodeToString(hash.Sum(nil)) != meta.SHA256 {
		return nil, fmt.Errorf("%s does not match %s", indexFile(eco), metadataFile)
	}
	return out, nil
}

// LookupDB returns a finding for every known vulnerability of the
// components, from the offline database, like Lookup does with the OSV
// API. Ecosystems the components need but the database lacks are
// returned in missing.
func LookupDB(db *DB, comps []finding.Component) (out []finding.Finding, missing []string, err error) {
	names := map[string]map[string]bool{}
	for _, comp := range comps {
		if pkg, ok := osvPackageOf(comp); ok {
			if names[pkg.Ecosystem] == nil {
				names[pkg.Ecosystem] = map[string]bool{}
			}
			names[pkg.Ecosystem][pkg.Name] = true
		}
	}
	byEco := map[string]map[string][]*osvVuln{}
	for _, eco := range DBEcosystems {
		if names[eco] == nil {
			continue
		}
		recs, err := db.records(eco, names[eco])
		if err != nil {
			return nil, nil, fmt.Errorf("offline vulnerability database (run \"jarsight db update\"): %w", err)
		}
		if recs == nil {
			missing = append(missing, eco)
		}
		byEco[eco] = recs
	}
	for _, comp := range comps {
		pkg, ok := osvPackageOf(comp)
		if !ok {
			continue
		}
		for _, v := range byEco[pkg.Ecosystem][pkg.Name] {
			if affects(v, pkg, comp.Version) {
				out = append(out, toFinding(v, comp, pkg))
			}
		}
	}
	return out, missing, nil
}

// affects reports whether version of pkg is affected by v, following the
// evaluation of the OSV schema (https://ossf.github.io/osv-schema/).
func affects(v *osvVuln, pkg osvPackage, version string) bool {
	parsed, err := semantic.Parse(version, pkg.Ecosystem)
	if err != nil {
		return false
	}
	for _, a := range v.Affected {
		if a.Package.Ecosystem != pkg.Ecosystem || a.Package.Name != pkg.Name {
			continue
		}
		if slices.Contains(a.Versions, version) {
			return true
		}
		for _, r := range a.Ranges {
			if (r.Type == "ECOSYSTEM" || r.Type == "SEMVER") && inRange(parsed, r.Events, pkg.Ecosystem) {
				return true
			}
		}
	}
	return false
}

// inRange evaluates the events of a range for v: sorted by version, an
// "introduced" at or below v marks it affected, a "fixed" at or below v
// or a "last_affected" below v marks it unaffected.
func inRange(v semantic.Version, events []osvEvent, eco string) bool {
	type event struct {
		ev  osvEvent
		ver semantic.Version // nil for introduced "0", the lowest version
	}
	var evs []event
	for _, e := range events {
		s := e.Introduced + e.Fixed + e.LastAffected
		if e.Limit != "" || s == "" {
			continue
		}
		if e.Introduced == "0" {
			evs = append(evs, event{ev: e})
			continue
		}
		ver, err := semantic.Parse(s, eco)
		if err != nil {
			continue
		}
		evs = append(evs, event{e, ver})
	}
	slices.SortStableFunc(evs, func(a, b event) int {
		switch {
		case a.ver == nil && b.ver == nil:
			return 0
		case a.ver == nil:
			return -1
		case b.ver == nil:
			return 1
		}
		c, _ := a.ver.Compare(b.ver)
		return c
	})
	affected := false
	for _, e := range evs {
		var c int // version of the event compared to v
		if e.ver == nil {
			c = -1
		} else {
			var err error
			if c, err = e.ver.Compare(v); err != nil {
				continue
			}
		}
		switch {
		case e.ev.Introduced != "" && c <= 0:
			affected = true
		case e.ev.Fixed != "" && c <= 0:
			affected = false
		case e.ev.LastAffected != "" && c < 0:
			affected = false
		}
	}
	return affected
}
