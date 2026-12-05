package jslibs

import (
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

func scan(t *testing.T, a *apkgen.APK) *Result {
	t.Helper()
	pkg, err := apk.Open(a.WriteFile(t), apk.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pkg.Close() })
	return Scan(pkg)
}

const cordovaPluginList = `cordova.define('cordova/plugin_list', function(require, exports, module) {
  module.exports = [ { "id": "cordova-plugin-camera.camera", "file": "plugins/cordova-plugin-camera/www/Camera.js" } ];
  module.exports.metadata = {
    "cordova-plugin-camera": "6.0.0",
    "@havesource/cordova-plugin-push": "4.0.0",
    "cordova-plugin-file": "../../etc",
    "Bad Name": "1.0.0"
  };
});
`

func TestScan(t *testing.T) {
	a := apkgen.New().
		// Banner in the content, misleading file name.
		Add("assets/www/js/vendor.js", []byte("/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */\n!function(a,b){}")).
		// No banner: recognized by its file name only.
		Add("assets/www/js/jquery-2.2.0.min.js", []byte("!function(a){}")).
		Add("assets/www/js/jquery-ui.js", []byte("/*! jQuery UI - v1.9.2 - 2012-11-23\n* http://jqueryui.com */")).
		Add("assets/www/js/app.js", []byte("console.log('jQuery v1.0 is not a banner');")).
		Add("assets/www/cordova_plugins.js", []byte(cordovaPluginList)).
		Add("assets/www/style.css", []byte("/*! jQuery v1.12.4 */"))
	res := scan(t, a)

	type comp struct{ typ, name, version, purl, method string }
	var got []comp
	for _, c := range res.Components {
		got = append(got, comp{string(c.Type), c.Name, c.Version, c.PURL, c.Evidence[0].Method})
	}
	want := []comp{
		{"javascript", "jquery", "1.12.4", "pkg:npm/jquery@1.12.4", MethodFileContent},
		{"javascript", "jquery", "2.2.0", "pkg:npm/jquery@2.2.0", MethodFilename},
		{"javascript", "jquery-ui", "1.9.2", "pkg:npm/jquery-ui@1.9.2", MethodFileContent},
		{"cordova-plugin", "cordova-plugin-camera", "6.0.0", "pkg:npm/cordova-plugin-camera@6.0.0", MethodCordovaPlugin},
		{"cordova-plugin", "@havesource/cordova-plugin-push", "4.0.0", "pkg:npm/%40havesource/cordova-plugin-push@4.0.0", MethodCordovaPlugin},
	}
	if !slices.Equal(got, want) {
		t.Errorf("components:\n got %v\nwant %v", got, want)
	}

	// jQuery 1.12.4 is affected by CVE-2019-11358 (prototype pollution,
	// fixed in 3.4.0); jQuery UI 1.9.2 by CVE-2021-41184 (fixed in 1.13.0).
	for _, want := range []struct{ id, path, fixed string }{
		{"GHSA-6c3j-c64m-qhgq", "assets/www/js/vendor.js", "3.4.0"},
		{"GHSA-gpqq-952q-5327", "assets/www/js/jquery-ui.js", "1.13.0"},
	} {
		i := slices.IndexFunc(res.Findings, func(f finding.Finding) bool {
			return f.RuleID == want.id && f.Location.Path == want.path
		})
		if i < 0 {
			t.Errorf("no %s finding for %s", want.id, want.path)
			continue
		}
		f := res.Findings[i]
		if f.Category != finding.CategoryVulnerability || f.Vulnerability == nil ||
			!slices.Equal(f.Vulnerability.FixedVersions, []string{want.fixed}) ||
			!strings.Contains(f.Evidence, "(fixed in "+want.fixed+")") || len(f.Title) > maxTitle+3 {
			t.Errorf("unexpected finding: %+v", f)
		}
	}

	var msgs []string
	for _, w := range res.Warnings {
		msgs = append(msgs, w.Message)
	}
	// "Bad Name" is not even taken for a plugin entry.
	if len(msgs) != 1 || !strings.Contains(msgs[0], "cordova-plugin-file") {
		t.Errorf("warnings = %q", msgs)
	}
}

func TestScanNoJavaScript(t *testing.T) {
	res := scan(t, apkgen.New().Add("res/raw/notes.txt", []byte("/*! jQuery v1.12.4 */")))
	if len(res.Components)+len(res.Findings)+len(res.Warnings) != 0 {
		t.Errorf("unexpected result: %+v", res)
	}
}

func TestCordovaWithoutMetadata(t *testing.T) {
	res := scan(t, apkgen.New().Add(CordovaPluginsPath, []byte("module.exports = [];")))
	if len(res.Components) != 0 || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0].Message, "no plugin metadata") {
		t.Errorf("unexpected result: %+v", res)
	}
}

func TestEmbeddedDatabase(t *testing.T) {
	db := defaultDatabase()
	if len(db.Libraries) < 50 || db.License != "Apache-2.0" {
		t.Fatalf("%d libraries, license %q", len(db.Libraries), db.License)
	}
	for _, name := range []string{"jquery", "jquery-ui", "jquery-mobile", "lodash", "moment.js", "angularjs", "bootstrap"} {
		if !slices.ContainsFunc(db.Libraries, func(l *Library) bool { return l.Name == name }) {
			t.Errorf("library %s missing", name)
		}
	}
}

func TestLoadDatabaseRejects(t *testing.T) {
	tests := map[string]string{
		"unknown field":       `{"libraries":[{"name":"x","oops":1,"vulnerabilities":[]}]}`,
		"no placeholder":      `{"libraries":[{"name":"x","filecontent":["jquery"],"vulnerabilities":[]}]}`,
		"no group":            `{"libraries":[{"name":"x","filecontent":["v§§version§§"],"vulnerabilities":[]}]}`,
		"bad regexp":          `{"libraries":[{"name":"x","filecontent":["(?<=a)(§§version§§)"],"vulnerabilities":[]}]}`,
		"bad severity":        `{"libraries":[{"name":"x","filecontent":["v(§§version§§)"],"vulnerabilities":[{"id":"A","severity":"meh","ranges":[{"below":"1"}]}]}]}`,
		"vulnerability no id": `{"libraries":[{"name":"x","filecontent":["v(§§version§§)"],"vulnerabilities":[{"severity":"LOW","ranges":[{"below":"1"}]}]}]}`,
	}
	for name, raw := range tests {
		if _, err := loadDatabase([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"1.12.4", "1.12.4", 0},
		{"1.12.4", "3.4.0", -1},
		{"1.10.0", "1.9.9", 1},
		{"1.9", "1.9.0", 0},
		{"3.0.0", "3.0.0-beta1", 1},
		{"3.0.0-rc.1", "3.0.0", -1},
		{"1.9.2", "1.9.0b1", 1},
		{"1.0RC2", "1.0", -1},
	}
	for _, tt := range tests {
		if got := compareVersions(tt.a, tt.b); got != tt.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestAffects(t *testing.T) {
	v := Vulnerability{Ranges: []Range{
		{AtOrAbove: "1.4.0", Below: "1.12.0"},
		{AtOrAbove: "1.12.3", Below: "3.0.0-beta1", Excludes: []string{"1.12.4-aem"}},
	}}
	tests := []struct {
		version, fixed string
		ok             bool
	}{
		{"1.3.9", "", false},
		{"1.4.0", "1.12.0", true},
		{"1.12.1", "", false},
		{"1.12.4", "3.0.0-beta1", true},
		{"1.12.4-aem", "", false},
		{"3.0.0", "", false},
	}
	if fixed, ok := (&Vulnerability{Ranges: []Range{{Below: "2.999.999"}}}).affects("1.12.4"); fixed != "" || !ok {
		t.Errorf("sentinel bound: got %q, %v", fixed, ok)
	}
	for _, tt := range tests {
		fixed, ok := v.affects(tt.version)
		if fixed != tt.fixed || ok != tt.ok {
			t.Errorf("affects(%q) = %q, %v; want %q, %v", tt.version, fixed, ok, tt.fixed, tt.ok)
		}
	}
}

func TestCleanVersionAndTitle(t *testing.T) {
	for in, want := range map[string]string{"1.12.4.min": "1.12.4", "2.0.0-min": "2.0.0", "1.0.": "1.0", "3.7.1": "3.7.1"} {
		if got := cleanVersion(in); got != want {
			t.Errorf("cleanVersion(%q) = %q, want %q", in, got, want)
		}
	}
	long := strings.Repeat("word ", 40)
	if got := shortTitle(long); len(got) > maxTitle+3 || !strings.HasSuffix(got, "…") {
		t.Errorf("shortTitle = %q", got)
	}
	if got := shortTitle("short"); got != "short" {
		t.Errorf("shortTitle(short) = %q", got)
	}
}

func TestRequiredLiteral(t *testing.T) {
	tests := map[string]string{
		`/\*!? jQuery v([0-9][0-9.a-z_\-]+)`:    " jQuery v",
		`(?i)jquery v([0-9]+)`:                  "",
		`(?:jQuery|Zepto) v([0-9]+)`:            "",
		`\* @license AngularJS v([0-9][0-9.]+)`: "* @license AngularJS v",
		`a(b)`:                                  "",
	}
	for expr, want := range tests {
		if got := string(requiredLiteral(expr)); got != want {
			t.Errorf("requiredLiteral(%q) = %q, want %q", expr, got, want)
		}
	}
	// Every embedded pattern still matches its own examples through the
	// filter: checked indirectly by TestScan; here, that literals exist
	// for most patterns, or the filter would not help.
	var with, total int
	for _, l := range defaultDatabase().Libraries {
		for _, lit := range l.literals {
			total++
			if len(lit) > 0 {
				with++
			}
		}
	}
	if with*2 < total {
		t.Errorf("only %d of %d patterns have a required literal", with, total)
	}
}
