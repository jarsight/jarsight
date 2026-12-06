package framework

import (
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/rules/rulestest"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

func open(t *testing.T, a *apkgen.APK) *apk.Package {
	t.Helper()
	pkg, err := apk.Open(a.WriteFile(t), apk.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pkg.Close() })
	return pkg
}

func TestDetect(t *testing.T) {
	tests := []struct {
		name  string
		files []string
		want  []finding.Framework
	}{
		{"native", []string{"classes.dex", "lib/arm64-v8a/libnative-lib.so"}, nil},
		{"flutter", []string{"lib/arm64-v8a/libapp.so", "lib/arm64-v8a/libflutter.so"},
			[]finding.Framework{{Name: Flutter, Evidence: "lib/arm64-v8a/libflutter.so"}}},
		{"flutter assets", []string{"assets/flutter_assets/AssetManifest.json"},
			[]finding.Framework{{Name: Flutter, Evidence: "assets/flutter_assets/AssetManifest.json"}}},
		{"react native", []string{"assets/index.android.bundle", "lib/x86/libreactnativejni.so"},
			[]finding.Framework{{Name: ReactNative, Evidence: "assets/index.android.bundle"}}},
		{"capacitor with cordova plugins", []string{"assets/capacitor.config.json", "assets/public/cordova.js"},
			[]finding.Framework{{Name: Capacitor, Evidence: "assets/capacitor.config.json"}}},
		{"cordova", []string{"assets/www/index.html", "assets/www/cordova.js"},
			[]finding.Framework{{Name: Cordova, Evidence: "assets/www/cordova.js"}}},
		{".net", []string{"lib/arm64-v8a/libmonodroid.so"},
			[]finding.Framework{{Name: DotNet, Evidence: "lib/arm64-v8a/libmonodroid.so"}}},
		{"unity", []string{"lib/armeabi-v7a/libil2cpp.so", "lib/armeabi-v7a/libunity.so"},
			[]finding.Framework{{Name: Unity, Evidence: "lib/armeabi-v7a/libunity.so"}}},
		{"qt", []string{"lib/arm64-v8a/libQt6Core_arm64-v8a.so"},
			[]finding.Framework{{Name: Qt, Evidence: "lib/arm64-v8a/libQt6Core_arm64-v8a.so"}}},
		{"several, in a fixed order", []string{"lib/arm64-v8a/libunity.so", "lib/arm64-v8a/libflutter.so"},
			[]finding.Framework{{Name: Flutter, Evidence: "lib/arm64-v8a/libflutter.so"}, {Name: Unity, Evidence: "lib/arm64-v8a/libunity.so"}}},
		// Library names count only under lib/<abi>/.
		{"lib outside lib/", []string{"assets/libflutter.so", "lib/libunity.so", "lib/a/b/libunity.so"}, nil},
		{"near misses", []string{"assets/www/cordova.json", "assets/index.android.bundle.map.txt", "assemblies"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := apkgen.New()
			for _, f := range tt.files {
				a.Add(f, []byte("x"))
			}
			if got := Detect(open(t, a)); !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

const cordovaJS = "assets/www/cordova.js"

// config builds a config.xml. Real ones declare the default namespace
// http://www.w3.org/ns/widgets, which apkgen cannot encode; it does not
// matter, because attributes without a prefix have no namespace anyway.
func config(body string) string {
	return `<widget id="com.example.app" version="1.0.0">` + body + `</widget>`
}

func TestCordova(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string // rule IDs
	}{
		{"safe", `<access origin="https://api.example.com"/>
			<allow-navigation href="https://example.com/*"/>
			<allow-intent href="https://*/*"/><allow-intent href="tel:*"/>
			<preference name="AndroidInsecureFileModeEnabled" value="false"/>`, nil},
		{"template defaults", `<access origin="*"/><allow-intent href="http://*/*"/><allow-intent href="https://*/*"/>`,
			[]string{RuleAccessAnyOrigin}},
		{"navigation wildcard", `<allow-navigation href="*"/>`, []string{RuleNavigationAnySite}},
		{"navigation any https host", `<allow-navigation href="https://*/*"/>`, []string{RuleNavigationAnySite}},
		{"navigation any scheme", `<allow-navigation href="*://*/*"/>`, []string{RuleNavigationAnySite}},
		{"subdomain wildcard is fine", `<allow-navigation href="https://*.example.com/*"/>`, nil},
		{"navigation over http", `<allow-navigation href="http://example.com/*"/>`, []string{RuleNavigationHTTP}},
		{"intent wildcard", `<allow-intent href="*"/>`, []string{RuleIntentAnyURL}},
		{"insecure file mode", `<preference name="AndroidInsecureFileModeEnabled" value="true"/>`, []string{RuleInsecureFileMode}},
		{"inside platform android", `<platform name="android"><allow-navigation href="*"/></platform>
			<platform name="ios"><allow-intent href="*"/></platform>`, []string{RuleNavigationAnySite}},
		{"duplicates reported once", `<access origin="*"/><access origin="*"/>`, []string{RuleAccessAnyOrigin}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := apkgen.New().Add(cordovaJS, []byte("//")).XML(t, ConventionalConfigPath, config(tt.body))
			res := analyze(t, open(t, a))
			var got []string
			for _, f := range res.Findings {
				got = append(got, f.RuleID)
				if f.Category != finding.CategoryConfiguration || f.Location.Path != ConventionalConfigPath ||
					!strings.Contains(f.Location.Detail, "line") || f.Evidence == "" {
					t.Errorf("unexpected finding: %+v", f)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tt.want) {
				t.Errorf("rules = %v, want %v", got, tt.want)
			}
			if len(res.Warnings) != 0 {
				t.Errorf("warnings: %v", res.Warnings)
			}
		})
	}
}

// With resource path obfuscation, config.xml is found through the
// resource table.
func TestCordovaObfuscatedPath(t *testing.T) {
	table := apkgen.NewTable("com.example.app")
	table.Add("xml", "config", apkgen.StrValue("res/Qz.xml"))
	a := apkgen.New().Add(cordovaJS, []byte("//")).
		Resources(table, apkgen.TableOptions{}).
		XML(t, "res/Qz.xml", config(`<allow-navigation href="*"/>`))
	res := analyze(t, open(t, a))
	if len(res.Findings) != 1 || res.Findings[0].Location.Path != "res/Qz.xml" {
		t.Errorf("findings: %+v, warnings: %v", res.Findings, res.Warnings)
	}
}

func TestCordovaProblems(t *testing.T) {
	tests := []struct {
		name string
		apk  func(t *testing.T) *apkgen.APK
		warn string
	}{
		{"no config", func(*testing.T) *apkgen.APK { return apkgen.New().Add(cordovaJS, []byte("//")) }, "without config.xml"},
		{"not binary XML", func(*testing.T) *apkgen.APK {
			return apkgen.New().Add(cordovaJS, []byte("//")).Add(ConventionalConfigPath, []byte("<widget/>"))
		}, "cannot parse"},
		{"wrong root", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Add(cordovaJS, []byte("//")).XML(t, ConventionalConfigPath, `<resources/>`)
		}, "no <widget> root"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := analyze(t, open(t, tt.apk(t)))
			if len(res.Findings) != 0 || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0].Message, tt.warn) {
				t.Errorf("findings %v, warnings %v", res.Findings, res.Warnings)
			}
		})
	}
	// config.xml of a non-Cordova app is not checked.
	a := apkgen.New().XML(t, ConventionalConfigPath, config(`<allow-navigation href="*"/>`))
	if res := analyze(t, open(t, a)); len(res.Findings)+len(res.Warnings) != 0 || len(res.Frameworks) != 0 {
		t.Errorf("non-Cordova app: %+v", res)
	}
}

func TestShort(t *testing.T) {
	long := strings.Repeat("é", maxValue)
	got := short(long)
	if !strings.HasSuffix(got, "…") || len(got) > maxValue+len("…") || !strings.HasPrefix(long, strings.TrimSuffix(got, "…")) {
		t.Errorf("short = %q", got)
	}
	if short("abc") != "abc" {
		t.Error("short changed a short string")
	}
}

// analyze runs Analyze and checks its findings against the rule catalog.
func analyze(t *testing.T, pkg *apk.Package) *Result {
	t.Helper()
	res := Analyze(pkg)
	rulestest.Check(t, res.Findings)
	return res
}
