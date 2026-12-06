// Package apkgen builds synthetic APK files for tests.
//
// Tests must never depend on real third-party APKs: every fixture is
// generated here, entry by entry, so that it is small, reviewable and
// redistributable. Malformed and hostile archives (path traversal,
// duplicate entries, corrupted AXML) can be built on purpose.
package apkgen

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ManifestPath is the location of the manifest inside an APK.
const ManifestPath = "AndroidManifest.xml"

type entry struct {
	name   string
	data   []byte
	method uint16
	raw    *zip.FileHeader // if set, data is written verbatim with this header
}

// APK is an in-memory APK under construction. Entries are written in the
// order they are added; duplicate and unsafe names are kept as given.
type APK struct {
	entries  []entry
	sigPairs []sigPair
}

type sigPair struct {
	id    uint32
	value []byte
}

// SigningBlock adds an ID-value pair to an APK Signing Block, written
// right before the central directory as signature schemes v2+ do. The
// values are not real signatures.
func (a *APK) SigningBlock(id uint32, value []byte) *APK {
	a.sigPairs = append(a.sigPairs, sigPair{id, value})
	return a
}

// New returns an empty APK.
func New() *APK {
	return &APK{}
}

// Add adds a deflate-compressed entry.
func (a *APK) Add(name string, data []byte) *APK {
	a.entries = append(a.entries, entry{name: name, data: data, method: zip.Deflate})
	return a
}

// AddStored adds an uncompressed entry, as APKs do for resources.arsc
// and native libraries.
func (a *APK) AddStored(name string, data []byte) *APK {
	a.entries = append(a.entries, entry{name: name, data: data, method: zip.Store})
	return a
}

// AddRaw adds an entry whose header and (already compressed) bytes are
// written verbatim. It is meant for hostile archives: unknown compression
// methods, wrong CRC-32 or sizes that do not match the data.
func (a *APK) AddRaw(hdr zip.FileHeader, raw []byte) *APK {
	a.entries = append(a.entries, entry{name: hdr.Name, data: raw, raw: &hdr})
	return a
}

// Manifest compiles a textual AndroidManifest.xml to binary XML and adds it.
// It fails the test if the XML is invalid.
func (a *APK) Manifest(tb testing.TB, xmlText string) *APK {
	tb.Helper()
	return a.Add(ManifestPath, MustAXML(tb, xmlText))
}

// Resources adds resources.arsc built from t.
func (a *APK) Resources(t *Table, opts TableOptions) *APK {
	return a.AddStored("resources.arsc", t.Encode(opts))
}

// XML compiles a textual XML resource (e.g. res/xml/*.xml) and adds it.
func (a *APK) XML(tb testing.TB, name, xmlText string) *APK {
	tb.Helper()
	return a.Add(name, MustAXML(tb, xmlText))
}

// DEX adds a DEX file whose string table holds strs.
func (a *APK) DEX(name string, strs ...string) *APK {
	return a.Add(name, EncodeDEX(strs))
}

// Classes adds a DEX file defining the given classes, named in Java form
// ("com.example.Foo" or "com.example.Outer$Inner").
func (a *APK) Classes(name string, classes ...string) *APK {
	desc := make([]string, len(classes))
	for i, c := range classes {
		desc[i] = "L" + strings.ReplaceAll(c, ".", "/") + ";"
	}
	return a.Add(name, EncodeDEXClasses(desc, nil))
}

// Bytes returns the APK as a ZIP archive.
func (a *APK) Bytes(tb testing.TB) []byte {
	tb.Helper()
	b, err := a.Build()
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// Build returns the APK as a ZIP archive. It is Bytes for code outside
// tests, such as tools/demo-apk.
func (a *APK) Build() ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range a.entries {
		if e.raw != nil {
			hdr := *e.raw
			w, err := zw.CreateRaw(&hdr)
			if err != nil {
				return nil, fmt.Errorf("apkgen: create raw %q: %w", e.name, err)
			}
			if _, err := w.Write(e.data); err != nil {
				return nil, fmt.Errorf("apkgen: write raw %q: %w", e.name, err)
			}
			continue
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: e.method})
		if err != nil {
			return nil, fmt.Errorf("apkgen: create %q: %w", e.name, err)
		}
		if _, err := w.Write(e.data); err != nil {
			return nil, fmt.Errorf("apkgen: write %q: %w", e.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("apkgen: close zip: %w", err)
	}
	if len(a.sigPairs) == 0 {
		return buf.Bytes(), nil
	}
	return insertSigningBlock(buf.Bytes(), a.sigPairs)
}

// insertSigningBlock puts an APK Signing Block between the entries and the
// central directory, and moves the directory offset in the EOCD record.
func insertSigningBlock(z []byte, pairs []sigPair) ([]byte, error) {
	eocd := bytes.LastIndex(z, []byte("PK\x05\x06"))
	if eocd < 0 || len(z)-eocd < 22 {
		return nil, fmt.Errorf("apkgen: no end of central directory")
	}
	cd := binary.LittleEndian.Uint32(z[eocd+16:])
	var body bytes.Buffer
	for _, p := range pairs {
		_ = binary.Write(&body, binary.LittleEndian, uint64(len(p.value)+4))
		_ = binary.Write(&body, binary.LittleEndian, p.id)
		body.Write(p.value)
	}
	size := uint64(body.Len() + 8 + 16)
	var block bytes.Buffer
	_ = binary.Write(&block, binary.LittleEndian, size)
	block.Write(body.Bytes())
	_ = binary.Write(&block, binary.LittleEndian, size)
	block.WriteString("APK Sig Block 42")

	out := make([]byte, 0, len(z)+block.Len())
	out = append(out, z[:cd]...)
	out = append(out, block.Bytes()...)
	out = append(out, z[cd:]...)
	e := eocd + block.Len()
	binary.LittleEndian.PutUint32(out[e+16:], cd+uint32(block.Len()))
	return out, nil
}

// WriteFile writes the APK to a temporary directory owned by the test and
// returns its path.
func (a *APK) WriteFile(tb testing.TB) string {
	tb.Helper()
	path := filepath.Join(tb.TempDir(), "test.apk")
	if err := os.WriteFile(path, a.Bytes(tb), 0o600); err != nil {
		tb.Fatalf("apkgen: write APK: %v", err)
	}
	return path
}

// MustAXML is EncodeAXML that fails the test on error.
func MustAXML(tb testing.TB, xmlText string) []byte {
	tb.Helper()
	b, err := EncodeAXML(xmlText)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}
