package apkgen

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"testing"
)

func TestAPKBytes(t *testing.T) {
	apk := New().
		Manifest(t, sampleManifest).
		DEX("classes.dex", "okhttp/4.12.0").
		AddStored("lib/arm64-v8a/libfoo.so", []byte("\x7fELF")).
		Add("META-INF/androidx.core_core.version", []byte("1.13.0\n")).
		Add("../evil.txt", []byte("traversal")).
		Add("dup.txt", []byte("first")).
		Add("dup.txt", []byte("second"))

	b := apk.Bytes(t)
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}

	want := []struct {
		name   string
		method uint16
		data   string
	}{
		{ManifestPath, zip.Deflate, ""},
		{"classes.dex", zip.Deflate, ""},
		{"lib/arm64-v8a/libfoo.so", zip.Store, "\x7fELF"},
		{"META-INF/androidx.core_core.version", zip.Deflate, "1.13.0\n"},
		{"../evil.txt", zip.Deflate, "traversal"},
		{"dup.txt", zip.Deflate, "first"},
		{"dup.txt", zip.Deflate, "second"},
	}
	if len(zr.File) != len(want) {
		t.Fatalf("got %d entries, want %d", len(zr.File), len(want))
	}
	for i, w := range want {
		f := zr.File[i]
		if f.Name != w.name || f.Method != w.method {
			t.Errorf("entry %d = %q (method %d), want %q (method %d)", i, f.Name, f.Method, w.name, w.method)
		}
		if w.data == "" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(got) != w.data {
			t.Errorf("entry %q = %q, want %q", w.name, got, w.data)
		}
	}
}

func TestAPKWriteFile(t *testing.T) {
	path := New().Add("a.txt", []byte("x")).WriteFile(t)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(b, []byte("PK\x03\x04")) {
		t.Errorf("not a ZIP file: % X", b[:4])
	}
}
