package apk

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

// FuzzOpen checks that arbitrary bytes never cause a panic and that reads
// stay within the limits.
func FuzzOpen(f *testing.F) {
	f.Add(apkgen.New().Add(ManifestPath, []byte("m")).DEX("classes.dex", "s").Bytes(f))
	f.Add(apkgen.New().AddRaw(zip.FileHeader{Name: "x", Method: 99, CompressedSize64: 1, UncompressedSize64: 1}, []byte("x")).Bytes(f))
	f.Add([]byte("PK\x05\x06" + string(make([]byte, 18))))
	f.Add(apkgen.New().Add(BundleConfigPath, nil).Add("base/manifest/AndroidManifest.xml", []byte("m")).
		Add("base/dex/classes.dex", []byte("d")).Add("base/root/classes.dex", []byte("r")).Bytes(f))

	limits := Limits{MaxEntries: 1000, MaxEntrySize: 1 << 20, MaxTotalRead: 4 << 20}
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "f.apk")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := Open(path, limits)
		if err != nil {
			return
		}
		defer p.Close()
		for _, e := range p.Entries() {
			b, err := e.Read()
			if err == nil && int64(len(b)) > limits.MaxEntrySize {
				t.Fatalf("entry %q read %d bytes, over the limit", e.Name, len(b))
			}
		}
		_ = p.DEXFiles()
		_ = p.NativeLibs()
		for _, m := range p.BundleModules() {
			v := p.Module(m)
			for _, e := range v.Entries() {
				if _, err := e.Read(); err == nil && v.EntryPath(e.Name) == "" {
					t.Fatalf("module %q entry %q has no bundle path", m, e.Name)
				}
				if unsafeName(e.Name) != "" && unsafeName(v.EntryPath(e.Name)) == "" {
					t.Fatalf("module %q maps %q to the unsafe name %q", m, v.EntryPath(e.Name), e.Name)
				}
			}
			_ = v.DEXFiles()
		}
		if p.read.Load() > limits.MaxTotalRead+limits.MaxEntrySize {
			t.Fatalf("read %d bytes in total, over the budget", p.read.Load())
		}
	})
}
