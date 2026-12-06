package trackers

import (
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/data"
	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/rules/rulestest"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

func TestEmbeddedDatabase(t *testing.T) {
	db, err := loadDatabase(data.ExodusTrackers, data.TweaselTrackers)
	if err != nil {
		t.Fatal(err)
	}
	if len(db.Trackers) < 300 {
		t.Errorf("only %d trackers", len(db.Trackers))
	}
	if !strings.Contains(db.Attribution, "Exodus Privacy") || Attribution() != db.Attribution {
		t.Errorf("attribution = %q", db.Attribution)
	}
	enriched := 0
	for _, tr := range db.Trackers {
		if len(tr.DataTypes) > 0 {
			enriched++
		}
	}
	if enriched < 10 {
		t.Errorf("only %d trackers enriched with tweasel data", enriched)
	}
}

func TestLoadDatabaseErrors(t *testing.T) {
	const tweasel = `{"source":"s","license":"CC0-1.0","retrieved":"d","labels":{"appId":"App ID"},"trackers":[{"slug":"x","name":"X","exodus_id":1,"data_types":["appId"]}]}`
	exodus := func(trackers string) string {
		return `{"source":"s","license":"ODbL-1.0","attribution":"Exodus Privacy","retrieved":"d","trackers":[` + trackers + `]}`
	}
	const one = `{"id":1,"name":"X","code_signatures":["com.x."]}`
	tests := []struct{ name, exodus, tweasel, wantErr string }{
		{"valid", exodus(one), tweasel, ""},
		{"unknown field", exodus(`{"id":1,"name":"X","code_signatures":["com.x."],"extra":1}`), tweasel, "unknown field"},
		{"no attribution", `{"license":"ODbL","trackers":[]}`, tweasel, "attribution"},
		{"duplicate", exodus(one + "," + one), tweasel, "duplicate"},
		{"no name", exodus(`{"id":2,"name":"","code_signatures":["a.b"]}`), tweasel, "without id or name"},
		{"no signature", exodus(`{"id":2,"name":"Y","code_signatures":[]}`), tweasel, "no code signature"},
		{"empty signature", exodus(`{"id":2,"name":"Y","code_signatures":["."]}`), tweasel, "empty signature"},
		{"unlabelled data type", exodus(one), strings.Replace(tweasel, `["appId"]`, `["nope"]`, 1), "no label"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, err := loadDatabase([]byte(tt.exodus), []byte(tt.tweasel))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if got := db.Trackers[0].DataTypes; !slices.Equal(got, []string{"App ID"}) {
					t.Errorf("data types = %q", got)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestMatcher(t *testing.T) {
	tr := func(id int, sigs ...string) *Tracker { return &Tracker{ID: id, Name: sigs[0], CodeSignatures: sigs} }
	m := newMatcher([]*Tracker{
		tr(1, "com.appsflyer."),
		tr(2, "com.facebook.appevents", "com.facebook.marketing."),
		tr(3, "io.sentry."),
		tr(4, ".LigatusManager"),
		tr(5, ".adtech.sdk."),
		tr(6, "com.a.b.c.d."),
	})
	tests := []struct {
		class string
		want  []int
	}{
		{"com.appsflyer.AppsFlyerLib", []int{1}},
		{"com.appsflyer.internal.AFa1bSDK$1", []int{1}},
		{"com.appsflyerx.Foo", nil}, // trailing dot: whole segment only
		{"com.facebook.appevents.AppEventsLogger", []int{2}},
		{"com.facebook.appeventsInternal.X", []int{2}}, // no trailing dot: prefix of a segment, as in Exodus
		{"com.facebook.login.LoginManager", nil},
		{"io.sentry.Sentry", []int{3}},
		{"shaded.io.sentry.Sentry", []int{3}}, // relocated copies are found too
		{"de.ligatus.android.LigatusManager", []int{4}},
		{"LigatusManager", nil}, // needs the leading dot
		{"net.adtech.sdk.Ad", []int{5}},
		{"adtech.sdk.Ad", nil},
		{"com.a.b.c.d.E", []int{6}},
		{"com.a.b.c.E", nil},
		{"Foo", nil},
		{"", nil},
	}
	for _, tt := range tests {
		var got []int
		m.match(tt.class, func(s signature) {
			if !slices.Contains(got, s.tracker.ID) {
				got = append(got, s.tracker.ID)
			}
		})
		if !slices.Equal(got, tt.want) {
			t.Errorf("match(%q) = %v, want %v", tt.class, got, tt.want)
		}
	}
}

// TestRealSignatures checks well-known SDK classes against the embedded
// Exodus database.
func TestRealSignatures(t *testing.T) {
	e := defaultDB()
	tests := []struct{ class, tracker string }{
		{"com.appsflyer.AppsFlyerLib", "AppsFlyer"},
		{"com.adjust.sdk.Adjust", "Adjust"},
		{"com.facebook.appevents.AppEventsLogger", "Facebook Analytics"},
		{"com.google.firebase.analytics.FirebaseAnalytics", "Google Firebase Analytics"},
	}
	for _, tt := range tests {
		var names []string
		e.m.match(tt.class, func(s signature) { names = append(names, s.tracker.Name) })
		if !slices.Contains(names, tt.tracker) {
			t.Errorf("%s: matched %q, want %q", tt.class, names, tt.tracker)
		}
	}
	var none []string
	for _, c := range []string{"com.example.app.MainActivity", "androidx.appcompat.app.AppCompatActivity", "kotlin.collections.CollectionsKt"} {
		e.m.match(c, func(s signature) { none = append(none, c+" → "+s.tracker.Name) })
	}
	if len(none) > 0 {
		t.Errorf("false positives: %q", none)
	}
}

func TestClassName(t *testing.T) {
	tests := []struct {
		desc, want string
		ok         bool
	}{
		{"Lcom/example/Foo;", "com.example.Foo", true},
		{"Lcom/example/Foo$Bar;", "com.example.Foo$Bar", true},
		{"LFoo;", "Foo", true},
		{"[Lcom/example/Foo;", "", false},
		{"I", "", false},
		{"L;", "", false},
	}
	for _, tt := range tests {
		got, ok := className([]byte(tt.desc))
		if got != tt.want || ok != tt.ok {
			t.Errorf("className(%q) = %q, %v", tt.desc, got, ok)
		}
	}
}

func scanAPK(t *testing.T, a *apkgen.APK) *Result {
	t.Helper()
	pkg, err := apk.Open(a.WriteFile(t), apk.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pkg.Close() })
	res := Scan(pkg)
	rulestest.Check(t, res.Findings)
	return res
}

func TestScan(t *testing.T) {
	res := scanAPK(t, apkgen.New().
		Classes("classes.dex",
			"com.example.app.MainActivity",
			"com.appsflyer.internal.AFb1xSDK",
			"com.appsflyer.AppsFlyerLib",
			// Two signatures of Facebook Analytics: counted once.
			"com.facebook.appevents.AppEventsLogger").
		Classes("classes2.dex", "com.appsflyer.AppsFlyerConversionListener", "com.adjust.sdk.Adjust").
		// Referenced but not defined: no detection.
		DEX("classes3.dex", "Lio/sentry/Sentry;").
		// Not loaded by Android: ignored.
		Classes("assets/hidden.dex", "com.mixpanel.android.mpmetrics.MixpanelAPI"))

	if len(res.Warnings) != 0 {
		t.Errorf("warnings: %v", res.Warnings)
	}
	got := map[string]Detection{}
	for _, d := range res.Detections {
		got[d.Tracker.Name] = d
	}
	if len(got) != 3 {
		t.Fatalf("detections: %v", res.Detections)
	}
	af := got["AppsFlyer"]
	if af.Path != "classes.dex" || af.Example != "com.appsflyer.AppsFlyerLib" || af.Classes != 3 || af.Signature != "com.appsflyer." {
		t.Errorf("AppsFlyer = %+v", af)
	}
	if fb := got["Facebook Analytics"]; fb.Classes != 1 {
		t.Errorf("Facebook Analytics = %+v", fb)
	}
	if adj := got["Adjust"]; adj.Path != "classes2.dex" {
		t.Errorf("Adjust = %+v", adj)
	}

	if len(res.Findings) != len(res.Detections) {
		t.Fatalf("%d findings for %d detections", len(res.Findings), len(res.Detections))
	}
	for i, f := range res.Findings {
		d := res.Detections[i]
		if i > 0 && res.Detections[i-1].Tracker.ID > d.Tracker.ID {
			t.Errorf("detections not sorted by Exodus ID")
		}
		if f.Category != finding.CategoryTracker || f.Severity != finding.SeverityLow ||
			f.RuleID == "" || !strings.Contains(f.Description, "Exodus Privacy") ||
			f.Location.Detail != "class "+d.Example || len(f.References) == 0 {
			t.Errorf("bad finding: %+v", f)
		}
	}
	// Adjust is covered by tweasel: the description lists what it sends.
	for _, f := range res.Findings {
		if f.Title == "Tracker: Adjust" && !strings.Contains(f.Description, "advertising ID") {
			t.Errorf("Adjust description lacks tweasel data: %s", f.Description)
		}
	}
}

func TestScanWarnings(t *testing.T) {
	res := scanAPK(t, apkgen.New().Add("classes.dex", []byte("not a dex file at all, sorry")))
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0].Message, "class list") {
		t.Errorf("warnings = %v", res.Warnings)
	}
}
