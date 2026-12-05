package apk

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

func openAPK(t *testing.T, a *apkgen.APK, limits Limits) *Package {
	t.Helper()
	p, err := Open(a.WriteFile(t), limits)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func names[E interface{ entryName() string }](es []E) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.entryName()
	}
	return out
}

func (e *Entry) entryName() string    { return e.Name }
func (n NativeLib) entryName() string { return n.Name }

// rawStored returns a header and payload for an uncompressed entry, with
// the given compression method and CRC-32.
func rawStored(name string, data []byte, method uint16, crc uint32) (zip.FileHeader, []byte) {
	return zip.FileHeader{
		Name:               name,
		Method:             method,
		CRC32:              crc,
		CompressedSize64:   uint64(len(data)),
		UncompressedSize64: uint64(len(data)),
	}, data
}

func TestOpen(t *testing.T) {
	a := apkgen.New().
		Add(ManifestPath, []byte("manifest")).
		DEX("classes10.dex", "c").
		DEX("classes2.dex", "b").
		DEX("classes.dex", "a").
		DEX("classes1.dex", "not loaded by Android").
		DEX("classes02.dex", "not loaded by Android").
		DEX("assets/classes3.dex", "hidden").
		AddStored("lib/x86_64/libz.so", []byte("z")).
		AddStored("lib/arm64-v8a/libssl.so", []byte("ssl")).
		AddStored("lib/arm64-v8a/sub/libnested.so", []byte("nested")).
		AddStored("lib/arm64-v8a/.so", []byte("no name")).
		Add("lib/", nil).
		Add("META-INF/androidx.core_core.version", []byte("1.13.0\n"))
	path := a.WriteFile(t)

	p, err := Open(path, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	raw, _ := os.ReadFile(path)
	sum := sha256.Sum256(raw)
	if p.SHA256 != hex.EncodeToString(sum[:]) || p.Size != int64(len(raw)) || p.Path != path {
		t.Errorf("bad metadata: sha256=%s size=%d path=%s", p.SHA256, p.Size, p.Path)
	}
	if len(p.Entries()) != 13 {
		t.Errorf("got %d entries, want 13", len(p.Entries()))
	}
	if w := p.Warnings(); len(w) != 0 {
		t.Errorf("unexpected warnings: %v", w)
	}

	if got, want := names(p.DEXFiles()), []string{"classes.dex", "classes2.dex", "classes10.dex"}; !slices.Equal(got, want) {
		t.Errorf("DEXFiles = %v, want %v", got, want)
	}

	libs := p.NativeLibs()
	if got, want := names(libs), []string{"lib/arm64-v8a/libssl.so", "lib/x86_64/libz.so"}; !slices.Equal(got, want) {
		t.Errorf("NativeLibs = %v, want %v", got, want)
	}
	if len(libs) == 2 && (libs[0].ABI != "arm64-v8a" || libs[1].ABI != "x86_64") {
		t.Errorf("ABIs = %s, %s", libs[0].ABI, libs[1].ABI)
	}

	versions := p.Match(func(n string) bool { return strings.HasPrefix(n, "META-INF/") && strings.HasSuffix(n, ".version") })
	if len(versions) != 1 {
		t.Fatalf("Match found %d .version files, want 1", len(versions))
	}
	if data, err := versions[0].Read(); err != nil || string(data) != "1.13.0\n" {
		t.Errorf("Read = %q, %v", data, err)
	}

	if e, ok := p.Lookup("lib/"); !ok || !e.IsDir() {
		t.Error("lib/ should be a directory entry")
	}
	if e, ok := p.Lookup(ManifestPath); !ok || e.IsDir() || e.Size != 8 {
		t.Errorf("Lookup(%s) = %+v, %v", ManifestPath, e, ok)
	}
}

func TestOpenErrors(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	many := apkgen.New()
	for i := range 5 {
		many.Add(strings.Repeat("x", i+1), nil)
	}

	tests := []struct {
		name    string
		path    string
		limits  Limits
		wantErr error
	}{
		{"missing file", filepath.Join(dir, "nope.apk"), Limits{}, fs.ErrNotExist},
		{"empty file", write("empty.apk", nil), Limits{}, ErrNotAPK},
		{"not a zip", write("text.apk", []byte("hello, I am not a zip")), Limits{}, ErrNotAPK},
		{"truncated zip", write("trunc.apk", apkgen.New().Add("a", []byte("abc")).Bytes(t)[:30]), Limits{}, ErrNotAPK},
		{"too many entries", write("many.apk", many.Bytes(t)), Limits{MaxEntries: 4}, ErrLimitExceeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := Open(tt.path, tt.limits)
			if err == nil {
				_ = p.Close()
			}
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("Open error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestReadLimits(t *testing.T) {
	bomb := make([]byte, 10<<20) // 10 MiB of zeros deflates to ~10 KiB
	tests := []struct {
		name    string
		apk     *apkgen.APK
		limits  Limits
		reads   []string
		wantErr error // for the last read
	}{
		{
			name:  "within limits",
			apk:   apkgen.New().Add("a", make([]byte, 1000)),
			reads: []string{"a"},
		},
		{
			name:    "zip bomb stopped by entry limit",
			apk:     apkgen.New().Add("bomb", bomb),
			limits:  Limits{MaxEntrySize: 1 << 20},
			reads:   []string{"bomb"},
			wantErr: ErrLimitExceeded,
		},
		{
			name:   "exactly at entry limit",
			apk:    apkgen.New().Add("a", make([]byte, 100)),
			limits: Limits{MaxEntrySize: 100},
			reads:  []string{"a"},
		},
		{
			name:    "total budget",
			apk:     apkgen.New().Add("a", make([]byte, 600)).Add("b", make([]byte, 600)),
			limits:  Limits{MaxEntrySize: 1000, MaxTotalRead: 1000},
			reads:   []string{"a", "b"},
			wantErr: ErrLimitExceeded,
		},
		{
			name:    "missing entry",
			apk:     apkgen.New().Add("a", nil),
			reads:   []string{"b"},
			wantErr: fs.ErrNotExist,
		},
		{
			// archive/zip itself rejects data longer than the declared size.
			name: "lying declared size is rejected",
			apk: apkgen.New().AddRaw(func() (zip.FileHeader, []byte) {
				data := make([]byte, 5000)
				h, d := rawStored("liar", data, zip.Store, crc32.ChecksumIEEE(data))
				h.UncompressedSize64 = 10 // claims to be tiny
				return h, d
			}()),
			limits:  Limits{MaxEntrySize: 100},
			reads:   []string{"liar"},
			wantErr: zip.ErrFormat,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := openAPK(t, tt.apk, tt.limits)
			var err error
			for _, name := range tt.reads {
				_, err = p.ReadFile(name)
			}
			if !errors.Is(err, tt.wantErr) && (err != nil || tt.wantErr != nil) {
				t.Errorf("last ReadFile error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestHostileArchives(t *testing.T) {
	payload := []byte("payload")
	crc := crc32.ChecksumIEEE(payload)

	tests := []struct {
		name         string
		apk          *apkgen.APK
		read         string
		wantData     string
		wantReadErr  error
		wantWarnings []string // substrings, in order
	}{
		{
			name: "path traversal and odd names",
			apk: apkgen.New().
				Add("../../etc/passwd", payload).
				Add("/abs", payload).
				Add(`lib\x86\libfoo.so`, payload).
				Add("a/../b", payload),
			read:         "../../etc/passwd",
			wantData:     "payload",
			wantWarnings: []string{"path traversal", "absolute path", "backslash", "path traversal"},
		},
		{
			name:         "duplicate entries keep the first",
			apk:          apkgen.New().Add(ManifestPath, []byte("first")).Add(ManifestPath, []byte("second")),
			read:         ManifestPath,
			wantData:     "first",
			wantWarnings: []string{"duplicate entry"},
		},
		{
			name:         "unknown compression method read as stored",
			apk:          apkgen.New().AddRaw(rawStored("classes.dex", payload, 0x5A5A, crc)),
			read:         "classes.dex",
			wantData:     "payload",
			wantWarnings: []string{"unknown compression method 23130"},
		},
		{
			name:         "unknown method with wrong CRC",
			apk:          apkgen.New().AddRaw(rawStored("classes.dex", payload, 0x5A5A, crc+1)),
			read:         "classes.dex",
			wantReadErr:  zip.ErrChecksum,
			wantWarnings: []string{"unknown compression method"},
		},
		{
			name:        "stored with wrong CRC",
			apk:         apkgen.New().AddRaw(rawStored("a", payload, zip.Store, crc+1)),
			read:        "a",
			wantReadErr: zip.ErrChecksum,
		},
		{
			name: "encrypted flag set",
			apk: apkgen.New().AddRaw(func() (zip.FileHeader, []byte) {
				h, d := rawStored("a", payload, zip.Store, crc)
				h.Flags |= 0x1
				return h, d
			}()),
			read:         "a",
			wantData:     "payload",
			wantWarnings: []string{"flagged as encrypted"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := openAPK(t, tt.apk, Limits{})
			data, err := p.ReadFile(tt.read)
			if tt.wantReadErr != nil {
				if !errors.Is(err, tt.wantReadErr) {
					t.Errorf("ReadFile error = %v, want %v", err, tt.wantReadErr)
				}
			} else if err != nil || string(data) != tt.wantData {
				t.Errorf("ReadFile = %q, %v; want %q", data, err, tt.wantData)
			}

			warnings := p.Warnings()
			if len(warnings) != len(tt.wantWarnings) {
				t.Fatalf("warnings = %v, want %d", warnings, len(tt.wantWarnings))
			}
			for i, w := range tt.wantWarnings {
				if !strings.Contains(warnings[i].Message, w) {
					t.Errorf("warning %d = %q, want substring %q", i, warnings[i].Message, w)
				}
			}
		})
	}
}

func TestConcurrentReads(t *testing.T) {
	a := apkgen.New()
	for i := range 20 {
		a.Add(strings.Repeat("f", i+1), bytes.Repeat([]byte{byte(i)}, 1000))
	}
	p := openAPK(t, a, Limits{})
	var wg sync.WaitGroup
	for _, e := range p.Entries() {
		wg.Go(func() {
			data, err := e.Read()
			if err != nil || len(data) != 1000 {
				t.Errorf("Read %s: len=%d err=%v", e.Name, len(data), err)
			}
		})
	}
	wg.Wait()
}
