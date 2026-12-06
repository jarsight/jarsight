package scan

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

const baseManifest = `<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app" android:versionCode="3" android:versionName="2.0">
  <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>
  <application android:debuggable="true" android:allowBackup="false"/>
</manifest>`

func splitManifest(pkg, split string) string {
	return `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="` + pkg +
		`" split="` + split + `"><application android:hasCode="false"/></manifest>`
}

func baseAPK(t *testing.T) []byte {
	return apkgen.New().Manifest(t, baseManifest).
		DEX("classes.dex", "okhttp/4.12.0").Bytes(t)
}

func abiSplit(t *testing.T, pkg string) []byte {
	return apkgen.New().Manifest(t, splitManifest(pkg, "config.arm64_v8a")).
		AddStored("lib/arm64-v8a/libcrypto.so", apkgen.ELF{Imports: []string{"memcpy", "__stack_chk_fail"}, Data: "\x00OpenSSL 1.1.1w  11 Sep 2023\x00"}.Bytes()).
		AddStored("lib/arm64-v8a/libflutter.so", apkgen.ELF{}.Bytes()).Bytes(t)
}

// write stores files in a temporary directory and returns their paths.
func write(t *testing.T, files map[string][]byte, order ...string) []string {
	t.Helper()
	dir := t.TempDir()
	var paths []string
	for _, name := range order {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, files[name], 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	return paths
}

func bundle(t *testing.T, entries map[string][]byte) []byte {
	a := apkgen.New()
	names := make([]string, 0, len(entries))
	for n := range entries {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		a.AddStored(n, entries[n])
	}
	return a.Bytes(t)
}

func TestRunSplits(t *testing.T) {
	base, split := baseAPK(t), abiSplit(t, "com.example.app")
	tests := []struct {
		name       string
		paths      func(t *testing.T) []string
		splits     []string
		splitPath  string // expected evidence path of OpenSSL
		targetBase string // expected base name of Target.Path
	}{
		{"files, split first", func(t *testing.T) []string {
			return write(t, map[string][]byte{"split_config.arm64_v8a.apk": split, "base.apk": base},
				"split_config.arm64_v8a.apk", "base.apk")
		}, []string{"split_config.arm64_v8a.apk"}, "split_config.arm64_v8a.apk!lib/arm64-v8a/libcrypto.so", "base.apk"},
		{"xapk", func(t *testing.T) []string {
			return write(t, map[string][]byte{"app.xapk": bundle(t, map[string][]byte{
				"com.example.app.apk": base, "config.arm64_v8a.apk": split, "manifest.json": []byte("{}")})}, "app.xapk")
		}, []string{"config.arm64_v8a.apk"}, "config.arm64_v8a.apk!lib/arm64-v8a/libcrypto.so", "app.xapk"},
		{"apks with standalones", func(t *testing.T) []string {
			return write(t, map[string][]byte{"app.apks": bundle(t, map[string][]byte{
				"splits/base-master.apk": base, "splits/base-arm64_v8a.apk": split,
				"standalones/standalone-arm64_v8a.apk": base, "toc.pb": []byte("x")})}, "app.apks")
		}, []string{"splits/base-arm64_v8a.apk"}, "splits/base-arm64_v8a.apk!lib/arm64-v8a/libcrypto.so", "app.apks"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := Run(context.Background(), tt.paths(t), Options{Offline: true})
			if err != nil {
				t.Fatal(err)
			}
			tg := res.Target
			if tg.PackageName != "com.example.app" || tg.VersionName != "2.0" || !slices.Equal(tg.Splits, tt.splits) ||
				filepath.Base(tg.Path) != tt.targetBase || len(tg.SHA256) != 64 {
				t.Errorf("target = %+v", tg)
			}
			if len(tg.Frameworks) != 1 || tg.Frameworks[0].Name != "Flutter" || !strings.Contains(tg.Frameworks[0].Evidence, "!lib/") {
				t.Errorf("frameworks = %+v", tg.Frameworks)
			}
			var openssl *finding.Component
			for i, c := range res.Components {
				if c.Name == "openssl" {
					openssl = &res.Components[i]
				}
			}
			if openssl == nil || openssl.Evidence[0].Path != tt.splitPath {
				t.Errorf("openssl = %+v", openssl)
			}
			// Manifest checks run on the base only: one debuggable finding,
			// none from the split's minimal manifest.
			var manifestRules []string
			for _, f := range res.Findings {
				if f.Category == finding.CategoryManifest {
					manifestRules = append(manifestRules, f.RuleID)
					if strings.Contains(f.Location.Path, "arm64") {
						t.Errorf("manifest finding from a split: %+v", f)
					}
				}
			}
			if !slices.Equal(manifestRules, []string{"JRS-MANIFEST-001"}) {
				t.Errorf("manifest findings = %v", manifestRules)
			}
		})
	}
}

func TestRunSplitsRejected(t *testing.T) {
	base, split := baseAPK(t), abiSplit(t, "com.example.app")
	other := abiSplit(t, "com.other.app")
	tests := []struct {
		name  string
		files map[string][]byte
		order []string
		err   string
	}{
		{"only splits", map[string][]byte{"a.apk": split}, []string{"a.apk", "a.apk"}, "no base APK"},
		{"two bases", map[string][]byte{"a.apk": base, "b.apk": base}, []string{"a.apk", "b.apk"}, "several base APKs"},
		{"split of another app", map[string][]byte{"a.apk": base, "b.apk": other}, []string{"a.apk", "b.apk"}, "belongs to com.other.app"},
		{"zip without APKs", map[string][]byte{"x.zip": bundle(t, map[string][]byte{"readme.txt": []byte("hi")})}, []string{"x.zip"}, "nor a set of APKs"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Run(context.Background(), write(t, tt.files, tt.order...), Options{Offline: true})
			if err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("err = %v, want %q", err, tt.err)
			}
		})
	}
}

// A single split alone is scanned as given, like any APK.
func TestRunSingleSplit(t *testing.T) {
	res, err := Run(context.Background(), write(t, map[string][]byte{"s.apk": abiSplit(t, "com.example.app")}, "s.apk"), Options{Offline: true})
	if err != nil || len(res.Target.Splits) != 0 {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

// APKs extracted from bundles go to a temporary directory that is removed
// after the scan, whether it succeeds or fails.
func TestBundleTempFilesRemoved(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	base, split := baseAPK(t), abiSplit(t, "com.example.app")
	good := write(t, map[string][]byte{"app.xapk": bundle(t, map[string][]byte{"base.apk": base, "s.apk": split})}, "app.xapk")
	bad := write(t, map[string][]byte{"bad.xapk": bundle(t, map[string][]byte{"a.apk": base, "b.apk": base})}, "bad.xapk")
	if _, err := Run(context.Background(), good, Options{Offline: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), bad, Options{Offline: true}); err == nil {
		t.Fatal("two bases accepted")
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}
