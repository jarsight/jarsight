// Package mapping reads R8 and ProGuard mapping files (mapping.txt), the
// record of how a build renamed the app's classes. With it, classes
// renamed by obfuscation ("a.b.c") are matched under their original names
// ("com.squareup.okhttp3.OkHttpClient").
//
// Only class lines are kept; fields, methods and line numbers are
// skipped. The format:
//
//	# pg_map_id: a7b4ca6...
//	com.example.Original -> a.b:
//	    int field -> a
//	    1:5:void method():10:14 -> b
package mapping

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// Limits bound what a mapping file may use.
const (
	// MaxSize is the largest mapping file read. Large apps produce
	// mappings of a few hundred megabytes.
	MaxSize = 2 << 30
	// maxClasses caps the renamed classes kept.
	maxClasses = 5_000_000
	// maxLine is the longest line considered; longer ones (huge method
	// signatures) are skipped, as they are never class lines.
	maxLine = 64 << 10
)

// ErrFormat is returned for files that are not mapping files.
var ErrFormat = errors.New("not an R8/ProGuard mapping file")

// Map holds the renamed classes of a mapping file.
type Map struct {
	// ID is the R8 map ID from the "# pg_map_id:" header, "" if absent
	// (ProGuard, old R8 versions). R8 also writes it into the DEX files
	// it produces, which allows checking that a mapping matches an app.
	ID string
	// Compiler is the "# compiler:" header (R8, ProGuard), "" if absent.
	Compiler string
	// Classes is the number of class lines read, renamed or not.
	Classes int
	// renamed maps obfuscated type descriptors ("La/b;") to the original
	// ones ("Lcom/example/Original;").
	renamed map[string][]byte
}

// Renamed returns the number of classes the build renamed.
func (m *Map) Renamed() int { return len(m.renamed) }

// Original returns the original type descriptor of an obfuscated one.
func (m *Map) Original(desc []byte) ([]byte, bool) {
	orig, ok := m.renamed[string(desc)]
	return orig, ok
}

// Load reads the mapping file at path.
func Load(path string) (*Map, error) {
	f, err := os.Open(path) // #nosec G304 -- the user chooses the mapping file
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Parse(f)
}

// Parse reads a mapping file.
func Parse(r io.Reader) (*Map, error) {
	m := &Map{renamed: map[string][]byte{}}
	br := bufio.NewReaderSize(io.LimitReader(r, MaxSize+1), 1<<20)
	var read int64
	skipping := false // inside a line longer than maxLine
	for {
		line, err := br.ReadSlice('\n')
		read += int64(len(line))
		if read > MaxSize {
			return nil, fmt.Errorf("mapping file larger than %d bytes", int64(MaxSize))
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			skipping = true
			continue
		case skipping:
			skipping = false
		case len(line) <= maxLine:
			if perr := m.line(line); perr != nil {
				return nil, perr
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	if m.Classes == 0 {
		return nil, ErrFormat
	}
	return m, nil
}

func (m *Map) line(line []byte) error {
	line = bytes.TrimRight(line, "\r\n")
	if len(line) == 0 {
		return nil
	}
	if line[0] == '#' {
		m.header(string(line))
		return nil
	}
	if line[0] == ' ' || line[0] == '\t' {
		return nil // field or method of the current class
	}
	orig, obf, ok := classLine(string(line))
	if !ok {
		if m.Classes == 0 {
			return ErrFormat
		}
		return nil // tolerate odd lines after a valid start
	}
	m.Classes++
	if orig == obf || strings.HasPrefix(obf, "R8$$REMOVED$$") {
		return nil
	}
	if len(m.renamed) >= maxClasses {
		return fmt.Errorf("mapping file renames more than %d classes", maxClasses)
	}
	m.renamed[descriptor(obf)] = []byte(descriptor(orig))
	return nil
}

func (m *Map) header(line string) {
	key, val, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "#")), ":")
	if !ok {
		return
	}
	val = strings.TrimSpace(val)
	switch strings.TrimSpace(key) {
	case "pg_map_id":
		if m.ID == "" && isHex(val) {
			m.ID = val
		}
	case "compiler":
		if m.Compiler == "" {
			m.Compiler = val
		}
	}
}

// classLine splits "original.Name -> obf.Name:".
func classLine(line string) (orig, obf string, ok bool) {
	body, ok := strings.CutSuffix(line, ":")
	if !ok {
		return "", "", false
	}
	orig, obf, ok = strings.Cut(body, " -> ")
	if !ok || !className(orig) || !className(obf) {
		return "", "", false
	}
	return orig, obf, true
}

// className accepts Java binary class names: no spaces, slashes or
// characters that cannot appear in a DEX type descriptor.
func className(s string) bool {
	if s == "" || len(s) > 1024 {
		return false
	}
	return !strings.ContainsAny(s, " \t/;[:()<>")
}

func descriptor(name string) string {
	return "L" + strings.ReplaceAll(name, ".", "/") + ";"
}

func isHex(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// markerKey precedes the map ID R8 writes into the DEX files it produces:
// ~~R8{"backend":"dex",...,"pg-map-id":"a7b4ca6...",...}
var markerKey = []byte(`"pg-map-id":"`)

// DEXMapID returns the R8 map ID recorded in a DEX file, "" if none: the
// code was not built by R8, or by an R8 version that did not record it.
func DEXMapID(dex []byte) string {
	i := bytes.Index(dex, []byte("~~R8{"))
	if i < 0 {
		return ""
	}
	end := bytes.IndexByte(dex[i:min(len(dex), i+4096)], '}')
	if end < 0 {
		return ""
	}
	marker := dex[i : i+end]
	j := bytes.Index(marker, markerKey)
	if j < 0 {
		return ""
	}
	id := marker[j+len(markerKey):]
	if k := bytes.IndexByte(id, '"'); k >= 0 {
		id = id[:k]
	}
	if !isHex(string(id)) {
		return ""
	}
	return string(id)
}
