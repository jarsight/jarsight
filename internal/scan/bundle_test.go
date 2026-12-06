package scan

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/inventory"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

// An app built with R8: OkHttp and Firebase Analytics renamed to a.* and
// b.*, and the R8 marker recording the map ID.
const (
	appManifest = `<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app" android:versionCode="7" android:versionName="3.1">
  <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="35"/>
  <application android:debuggable="true" android:allowBackup="true" android:label="@0x7f010000">
    <activity android:name=".Share" android:exported="true"/>
  </application>
</manifest>`
	mapID      = "0123abcd"
	r8Marker   = `~~R8{"backend":"dex","compilation-mode":"release","pg-map-id":"` + mapID + `","r8-mode":"full","version":"8.13.17"}`
	appMapping = "# compiler: R8\n# pg_map_id: " + mapID + "\n" +
		"okhttp3.OkHttpClient -> a.a:\nokhttp3.Call -> a.b:\nokhttp3.Request -> a.c:\n" +
		"com.google.firebase.analytics.FirebaseAnalytics -> b.a:\n    void logEvent() -> a\n" +
		"com.example.app.Share -> com.example.app.Share:\n"
)

func appDEX() []byte {
	return apkgen.EncodeDEXClasses([]string{"La/a;", "La/b;", "La/c;", "Lb/a;", "Lcom/example/app/Share;"}, []string{r8Marker})
}

func appTable() *apkgen.Table {
	tbl := apkgen.NewTable("com.example.app")
	tbl.Add("string", "app_name", apkgen.StrValue("Example"))
	// A fake key, built at run time so that the source holds no string
	// in the format of a real key (secret scanners would flag it).
	tbl.Add("string", "maps_key", apkgen.StrValue("AIza"+strings.Repeat("Fake", 8)+"Key"))
	return tbl
}

func appFiles() map[string][]byte {
	return map[string][]byte{
		"classes.dex":                         appDEX(),
		"META-INF/androidx.core_core.version": []byte("1.13.1\n"),
	}
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func appAPK(t *testing.T) string {
	a := apkgen.New().Manifest(t, appManifest).Resources(appTable(), apkgen.TableOptions{})
	files := appFiles()
	for _, n := range slices.Sorted(mapsKeys(files)) {
		a.Add(n, files[n])
	}
	return writeFile(t, "app.apk", a.Bytes(t))
}

func appBundle(t *testing.T, mapping string, deps ...string) *apkgen.Bundle {
	b := apkgen.NewBundle().Module(t, "base", appManifest, appTable(), appFiles())
	if mapping != "" {
		b.Add(apk.BundleMappingPath, []byte(mapping))
	}
	if len(deps) > 0 {
		b.Dependencies(deps...)
	}
	return b
}

func mapsKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// summary is what must not depend on the package format.
type summary struct {
	rules      []string
	components []string
}

func summarize(res *finding.Result) summary {
	var s summary
	for _, f := range res.Findings {
		s.rules = append(s.rules, f.RuleID)
	}
	for _, c := range res.Components {
		s.components = append(s.components, c.Group+":"+c.Name+":"+c.Version)
	}
	slices.Sort(s.rules)
	slices.Sort(s.components)
	return s
}

func hasComponent(res *finding.Result, group, name string) bool {
	return slices.ContainsFunc(res.Components, func(c finding.Component) bool { return c.Group == group && c.Name == name })
}

func hasTracker(res *finding.Result) bool {
	return slices.ContainsFunc(res.Findings, func(f finding.Finding) bool { return f.Category == finding.CategoryTracker })
}

func TestRunMapping(t *testing.T) {
	apkPath := appAPK(t)
	tests := []struct {
		name     string
		mapping  string // file contents; "" for none
		wantErr  string
		obfusc   bool // renamed libraries recognized
		verified bool
		warning  string
	}{
		{"no mapping", "", "", false, false, ""},
		{"matching mapping", appMapping, "", true, true, ""},
		{"mapping of another build", strings.Replace(appMapping, mapID, "ffff0000", 1), "for another build", false, false, ""},
		{"mapping without ID", strings.Replace(appMapping, "# pg_map_id: "+mapID+"\n", "", 1), "", true, false, "mapping has no R8 map ID"},
		{"not a mapping", "<html></html>\n", "not an R8/ProGuard mapping file", false, false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{Offline: true}
			if tc.mapping != "" {
				opts.Mapping = writeFile(t, "mapping.txt", []byte(tc.mapping))
			}
			res, err := Run(context.Background(), []string{apkPath}, opts)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := hasComponent(res, "com.squareup.okhttp3", "okhttp"); got != tc.obfusc {
				t.Errorf("okhttp found = %v, want %v", got, tc.obfusc)
			}
			if got := hasTracker(res); got != tc.obfusc {
				t.Errorf("tracker found = %v, want %v", got, tc.obfusc)
			}
			m := res.Target.Mapping
			switch {
			case tc.mapping == "":
				if m != nil {
					t.Errorf("Mapping = %+v, want nil", m)
				}
			case m == nil || m.Source != finding.MappingFile || m.Verified != tc.verified || m.Renamed != 4:
				t.Errorf("Mapping = %+v", m)
			}
			if tc.warning != "" && !slices.ContainsFunc(res.Warnings, func(w finding.Warning) bool { return strings.Contains(w.Message, tc.warning) }) {
				t.Errorf("no warning %q in %v", tc.warning, res.Warnings)
			}
		})
	}
}

func TestRunBundle(t *testing.T) {
	apkRes, err := Run(context.Background(), []string{appAPK(t)}, Options{Offline: true, Mapping: writeFile(t, "mapping.txt", []byte(appMapping))})
	if err != nil {
		t.Fatal(err)
	}

	aab := appBundle(t, appMapping, "com.squareup.okhttp3:okhttp:4.12.0", "androidx.core:core:1.13.1", "bad coordinate::").
		XML(t, "base", "res/xml/unused.xml", `<paths/>`).WriteFile(t)
	res, err := Run(context.Background(), []string{aab}, Options{Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	tg := res.Target
	if tg.Format != finding.FormatAAB || tg.PackageName != "com.example.app" || tg.VersionName != "3.1" ||
		tg.MinSDK != 26 || tg.TargetSDK != 35 || len(tg.Splits) != 0 || len(tg.Modules) != 0 {
		t.Errorf("target = %+v", tg)
	}
	if apkRes.Target.Format != finding.FormatAPK {
		t.Errorf("APK format = %q", apkRes.Target.Format)
	}
	if m := tg.Mapping; m == nil || m.Source != finding.MappingBundle || !m.Verified || m.Path != apk.BundleMappingPath {
		t.Errorf("Mapping = %+v", m)
	}

	// Same findings as the APK; the components add the declared versions.
	a, b := summarize(apkRes), summarize(res)
	if !slices.Equal(a.rules, b.rules) {
		t.Errorf("findings differ:\nAPK %v\nAAB %v", a.rules, b.rules)
	}
	if !slices.Contains(a.components, "com.squareup.okhttp3:okhttp:") || !slices.Contains(b.components, "com.squareup.okhttp3:okhttp:4.12.0") ||
		slices.Contains(b.components, "com.squareup.okhttp3:okhttp:") {
		t.Errorf("okhttp:\nAPK %v\nAAB %v", a.components, b.components)
	}
	for _, c := range res.Components {
		if c.Name == "core" && c.Group == "androidx.core" {
			methods := []string{}
			for _, e := range c.Evidence {
				methods = append(methods, e.Method+" "+e.Path)
			}
			slices.Sort(methods)
			want := []string{
				inventory.MethodBundleDependencies + " " + apk.BundleDependenciesPath,
				inventory.MethodMetaInfVersion + " base/root/META-INF/androidx.core_core.version",
			}
			if !slices.Equal(methods, want) {
				t.Errorf("androidx.core evidence = %v, want %v", methods, want)
			}
		}
	}

	// Paths are paths in the bundle.
	for _, f := range res.Findings {
		p := f.Location.Path
		if p != "" && !strings.HasPrefix(p, "base/") {
			t.Errorf("finding path %q is not a bundle path (%s)", p, f.RuleID)
		}
	}
	if !slices.ContainsFunc(res.Findings, func(f finding.Finding) bool {
		return f.Location.Path == "base/manifest/AndroidManifest.xml" && f.RuleID == "JRS-MANIFEST-001"
	}) {
		t.Errorf("no debuggable finding at the bundle's manifest: %+v", res.Findings)
	}
	if !slices.ContainsFunc(res.Findings, func(f finding.Finding) bool {
		return f.Category == finding.CategorySecret && f.Location.Path == "base/resources.pb"
	}) {
		t.Errorf("no secret found in resources.pb: %+v", res.Findings)
	}
	if slices.ContainsFunc(res.Findings, func(f finding.Finding) bool { return f.Category == finding.CategorySigning }) {
		t.Error("APK signature findings reported for a bundle")
	}
}

func TestRunBundleModules(t *testing.T) {
	feature := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" xmlns:dist="http://schemas.android.com/apk/distribution"
    package="com.example.app" android:split="maps"><application android:hasCode="true"/></manifest>`
	aab := appBundle(t, "").
		Module(t, "maps", strings.Replace(feature, "android:split", "split", 1), nil, map[string][]byte{
			"lib/arm64-v8a/libcrypto.so": apkgen.ELF{Data: "\x00OpenSSL 1.1.1w  11 Sep 2023\x00"}.Bytes(),
		}).WriteFile(t)
	res, err := Run(context.Background(), []string{aab}, Options{Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Target.Modules, []string{"maps"}) || res.Target.Mapping != nil {
		t.Errorf("target = %+v", res.Target)
	}
	if hasComponent(res, "com.squareup.okhttp3", "okhttp") || hasTracker(res) {
		t.Error("renamed classes recognized without a mapping")
	}
	found := false
	for _, c := range res.Components {
		if c.Name == "openssl" {
			found = c.Evidence[0].Path == "maps/lib/arm64-v8a/libcrypto.so"
		}
	}
	if !found {
		t.Errorf("OpenSSL not found in the feature module: %+v", res.Components)
	}
}

func TestRunBundleBadMapping(t *testing.T) {
	other := strings.Replace(appMapping, mapID, "ffff0000", 1)
	aab := appBundle(t, other).WriteFile(t)

	// The bundle's own mapping of another build is not used: a warning.
	res, err := Run(context.Background(), []string{aab}, Options{Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Target.Mapping != nil || hasTracker(res) {
		t.Errorf("mapping of another build used: %+v", res.Target.Mapping)
	}
	if !slices.ContainsFunc(res.Warnings, func(w finding.Warning) bool { return strings.Contains(w.Message, "another build") }) {
		t.Errorf("no warning: %v", res.Warnings)
	}

	// --mapping replaces the bundle's.
	res, err = Run(context.Background(), []string{aab}, Options{Offline: true, Mapping: writeFile(t, "mapping.txt", []byte(appMapping))})
	if err != nil {
		t.Fatal(err)
	}
	if m := res.Target.Mapping; m == nil || m.Source != finding.MappingFile || !m.Verified || !hasTracker(res) {
		t.Errorf("Mapping = %+v", m)
	}

	// A bundle is the whole app: no other files with it.
	if _, err := Run(context.Background(), []string{aab, appAPK(t)}, Options{Offline: true}); err == nil || !strings.Contains(err.Error(), "on its own") {
		t.Errorf("err = %v", err)
	}
}
