package apk

import (
	"slices"
	"testing"

	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

func TestBundleModules(t *testing.T) {
	a := apkgen.New().
		Add(BundleConfigPath, []byte{}).
		Add("feature_maps/manifest/AndroidManifest.xml", []byte("m")).
		Add("base/manifest/AndroidManifest.xml", []byte("m")).
		Add("asset_pack/manifest/AndroidManifest.xml", []byte("m")).
		Add("deep/er/manifest/AndroidManifest.xml", []byte("m")).
		Add("base/dex/classes.dex", []byte("dex1")).
		Add("base/dex/classes2.dex", []byte("dex2")).
		Add("base/lib/arm64-v8a/libfoo.so", []byte("elf")).
		Add("base/assets/www/index.html", []byte("<html>")).
		Add("base/res/xml/config.xml", []byte("xml")).
		Add("base/resources.pb", []byte("pb")).
		Add("base/assets.pb", []byte("meta")).
		Add("base/native.pb", []byte("meta")).
		Add("base/root/META-INF/androidx.core_core.version", []byte("1.13.0")).
		Add("base/root/play-services-basement.properties", []byte("version=18.4.0")).
		Add("base/root/AndroidManifest.xml", []byte("must not replace the manifest")).
		Add("feature_maps/dex/classes.dex", []byte("feature dex")).
		Add(BundleMappingPath, []byte("com.a.B -> a:\n"))
	p := openAPK(t, a, DefaultLimits)

	if !p.IsBundle() {
		t.Fatal("IsBundle = false")
	}
	if got, want := p.BundleModules(), []string{"base", "asset_pack", "feature_maps"}; !slices.Equal(got, want) {
		t.Errorf("BundleModules = %v, want %v", got, want)
	}

	base := p.Module("base")
	if !base.Proto || !base.IsModule() || p.IsModule() {
		t.Errorf("Proto = %v, IsModule = %v, bundle IsModule = %v", base.Proto, base.IsModule(), p.IsModule())
	}
	want := []string{
		"AndroidManifest.xml", "classes.dex", "classes2.dex", "lib/arm64-v8a/libfoo.so",
		"assets/www/index.html", "res/xml/config.xml", "resources.arsc",
		"META-INF/androidx.core_core.version", "play-services-basement.properties",
	}
	got := names(base.Entries())
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("entries = %v\nwant %v", got, want)
	}
	if dex := names(base.DEXFiles()); !slices.Equal(dex, []string{"classes.dex", "classes2.dex"}) {
		t.Errorf("DEXFiles = %v", dex)
	}
	if libs := base.NativeLibs(); len(libs) != 1 || libs[0].Name != "lib/arm64-v8a/libfoo.so" {
		t.Errorf("NativeLibs = %v", libs)
	}
	data, err := base.ReadFile(ManifestPath)
	if err != nil || string(data) != "m" {
		t.Errorf("manifest = %q, %v; root/AndroidManifest.xml must not replace it", data, err)
	}
	if w := base.Warnings(); len(w) != 1 || w[0].Entry != "base/root/AndroidManifest.xml" {
		t.Errorf("Warnings = %v, want one for the conflicting root/ file", w)
	}
	for name, origin := range map[string]string{
		"classes2.dex":                      "base/dex/classes2.dex",
		"resources.arsc":                    "base/resources.pb",
		"play-services-basement.properties": "base/root/play-services-basement.properties",
		"not/there":                         "not/there",
	} {
		if got := base.EntryPath(name); got != origin {
			t.Errorf("EntryPath(%q) = %q, want %q", name, got, origin)
		}
	}
	if got := p.EntryPath("classes.dex"); got != "classes.dex" {
		t.Errorf("bundle EntryPath = %q", got)
	}

	feature := p.Module("feature_maps")
	data, err = feature.ReadFile("classes.dex")
	if err != nil || string(data) != "feature dex" {
		t.Errorf("feature classes.dex = %q, %v", data, err)
	}
	if _, ok := feature.Lookup("resources.arsc"); ok {
		t.Error("feature module has the base's resources")
	}
}

func TestBundleReadBudgetShared(t *testing.T) {
	big := make([]byte, 600)
	a := apkgen.New().
		Add(BundleConfigPath, []byte{}).
		Add("base/manifest/AndroidManifest.xml", big).
		Add("feature/manifest/AndroidManifest.xml", big)
	limits := DefaultLimits
	limits.MaxTotalRead = 1000
	p := openAPK(t, a, limits)
	if _, err := p.Module("base").ReadFile(ManifestPath); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Module("feature").ReadFile(ManifestPath); err == nil {
		t.Error("modules do not share the bundle's read budget")
	}
}

func TestNotBundle(t *testing.T) {
	tests := []struct {
		name string
		a    *apkgen.APK
	}{
		{"APK", apkgen.New().Add(ManifestPath, []byte("m"))},
		{"config without modules", apkgen.New().Add(BundleConfigPath, []byte{})},
		{"modules without config", apkgen.New().Add("base/manifest/AndroidManifest.xml", []byte("m"))},
		{"unsafe module name", apkgen.New().Add(BundleConfigPath, []byte{}).Add("../manifest/AndroidManifest.xml", []byte("m"))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Open(tc.a.WriteFile(t), DefaultLimits)
			if err != nil {
				return // rejected outright: fine too
			}
			defer p.Close()
			if p.IsBundle() {
				t.Errorf("IsBundle = true (modules %v)", p.BundleModules())
			}
		})
	}
}

type fakeMapper map[string]string

func (m fakeMapper) Original(desc []byte) ([]byte, bool) {
	o, ok := m[string(desc)]
	return []byte(o), ok
}

func TestDeobfuscate(t *testing.T) {
	p := openAPK(t, apkgen.New().Add(ManifestPath, []byte("m")), DefaultLimits)
	if got := string(p.Deobfuscate([]byte("La/b;"))); got != "La/b;" {
		t.Errorf("without mapper: %q", got)
	}
	p.SetClassMapper(fakeMapper{"La/b;": "Lokhttp3/OkHttpClient;"})
	for in, want := range map[string]string{"La/b;": "Lokhttp3/OkHttpClient;", "La/c;": "La/c;"} {
		if got := string(p.Deobfuscate([]byte(in))); got != want {
			t.Errorf("Deobfuscate(%s) = %s, want %s", in, got, want)
		}
	}
}
