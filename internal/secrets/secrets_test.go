package secrets

import (
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/data"
	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

// Test secrets are never written literally in Go code: they come from the
// fake examples in data/secrets.json, so that this file does not trip
// secret scanners.
func example(t *testing.T, id string) string {
	t.Helper()
	for _, r := range defaultRules().rules {
		if r.ID == id {
			got := r.find([]byte(r.Examples[0]))
			if len(got) != 1 {
				t.Fatalf("rule %s: first example yields %v", id, got)
			}
			return got[0]
		}
	}
	t.Fatalf("no rule %s", id)
	return ""
}

func TestEmbeddedRules(t *testing.T) {
	rules, err := loadRules(data.Secrets)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		t.Run(r.ID, func(t *testing.T) {
			for _, ex := range r.Examples {
				if got := r.find([]byte(ex)); len(got) != 1 {
					t.Errorf("example %q: found %q, want exactly one secret", ex, got)
				}
			}
			for _, ce := range r.Counterexamples {
				if got := r.find([]byte(ce)); len(got) != 0 {
					t.Errorf("counterexample %q: found %q", ce, got)
				}
			}
			for _, other := range rules {
				if other == r {
					continue
				}
				for _, ex := range r.Examples {
					if got := other.find([]byte(ex)); len(got) != 0 {
						t.Errorf("example %q also matches rule %s", ex, other.ID)
					}
				}
			}
		})
	}
}

func TestLoadRulesErrors(t *testing.T) {
	const valid = `{"id":"x","title":"T","severity":"HIGH","anchors":["tok_"],"pattern":"(?P<secret>tok_[a-z]{4})","description":"D","references":["https://example.com"],"source":"docs","examples":["tok_abcd"]}`
	wrap := func(rules ...string) string { return `{"schema":1,"rules":[` + strings.Join(rules, ",") + `]}` }
	edit := func(from, to string) string { return wrap(strings.Replace(valid, from, to, 1)) }
	tests := []struct{ name, in, wantErr string }{
		{"valid", wrap(valid), ""},
		{"bad JSON", "[", "decode"},
		{"unknown field", edit(`"id":"x"`, `"id":"x","typo":1`), "unknown field"},
		{"schema", `{"schema":9,"rules":[]}`, "schema"},
		{"duplicate", wrap(valid, valid), "duplicate"},
		{"missing id", edit(`"id":"x"`, `"id":""`), "missing id"},
		{"missing title", edit(`"title":"T"`, `"title":""`), "title"},
		{"bad severity", edit(`"severity":"HIGH"`, `"severity":"SEVERE"`), "severity"},
		{"missing severity", edit(`"severity":"HIGH"`, `"severity":"UNKNOWN"`), "severity"},
		{"no anchors", edit(`"anchors":["tok_"]`, `"anchors":[]`), "anchors"},
		{"empty anchor", edit(`"anchors":["tok_"]`, `"anchors":["tok_",""]`), "empty anchor"},
		{"no source", edit(`"source":"docs"`, `"source":""`), "source"},
		{"no references", edit(`"references":["https://example.com"]`, `"references":[]`), "references"},
		{"bad regex", edit(`[a-z]{4}`, `[a-z{4}`), "pattern"},
		{"no secret group", edit(`(?P<secret>tok_[a-z]{4})`, `(tok_[a-z]{4})`), "secret"},
		{"example without anchor", edit(`"examples":["tok_abcd"]`, `"examples":["abcd"]`), "anchors"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadRules([]byte(tt.in))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestRedact(t *testing.T) {
	tests := []struct {
		v       string
		anchors []string
		want    string
	}{
		{"short", nil, "*****"},
		{"abcdefghijkl", nil, "************"},
		{"abcdefghijklmnopqrstuvwxyz0123456789", nil, "abcdefghi…6789"},
		{"pre_" + strings.Repeat("x", 30) + "TAIL", []string{"pre_"}, "pre_xxxxx…TAIL"}, // 38/4 = 9 kept
		{"verylongprefix_abcdefgh", []string{"verylongprefix_"}, "verylon…efgh"},        // capped at half
		{"AKIA" + strings.Repeat("Z", 12) + "WXYZ", []string{"AKIA"}, "AKIAZZ…WXYZ"},
	}
	for _, tt := range tests {
		if got := redact(tt.v, tt.anchors); got != tt.want {
			t.Errorf("redact(%q) = %q, want %q", tt.v, got, tt.want)
		}
		// Never reveal more than half of the value (plus the ellipsis).
		if got := redact(tt.v, tt.anchors); len(strings.ReplaceAll(got, "…", "")) > len(tt.v)/2 && len(tt.v) > 12 {
			t.Errorf("redact(%q) = %q reveals more than half of the value", tt.v, got)
		}
	}
}

func scan(t *testing.T, a *apkgen.APK) *Result {
	t.Helper()
	pkg, err := apk.Open(a.WriteFile(t), apk.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pkg.Close() })
	return Scan(pkg)
}

func TestScanLocations(t *testing.T) {
	aws := example(t, "aws-access-key-id")
	gkey := example(t, "google-api-key")
	stripe := example(t, "stripe-live-secret-key")
	hook := example(t, "slack-webhook")
	sendgrid := example(t, "sendgrid-api-key")
	gh := example(t, "github-token")
	fb := example(t, "firebase-database-url")

	tbl := apkgen.NewTable("com.example.app")
	tbl.Add("string", "stripe_key", apkgen.StrValue(stripe))
	tbl.Add("string", "firebase_database_url", apkgen.StrValue(fb))
	tbl.Add("string", "app_name", apkgen.StrValue("Example"))

	elf := append([]byte("\x7fELF\x00\x01\x02"), gh...)
	elf = append(elf, 0)

	res := scan(t, apkgen.New().
		Manifest(t, `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
		  <application><meta-data android:name="com.google.android.geo.API_KEY" android:value="`+gkey+`"/></application>
		</manifest>`).
		DEX("classes.dex", "Lcom/example/Api;", aws, "AKIAIOSFODNN7EXAMPLE", "x"+aws+"x").
		Resources(tbl, apkgen.TableOptions{}).
		Add("assets/config.json", []byte(`{"slack": "`+hook+`",
  "key": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun..."}`)).
		Add("res/raw/mail.properties", []byte("sendgrid="+sendgrid)).
		AddStored("lib/arm64-v8a/libkeys.so", elf).
		Add("assets/logo.png", []byte(aws)).
		Add("assets/other.dex", []byte(stripe)))

	type got struct{ rule, sev, path, detail string }
	var gotList []got
	for _, f := range res.Findings {
		gotList = append(gotList, got{f.RuleID, f.Severity.String(), f.Location.Path, f.Location.Detail})
	}
	want := []got{
		{"JRS-SECRET-AWS-ACCESS-KEY-ID", "CRITICAL", "classes.dex", ""},
		{"JRS-SECRET-GOOGLE-API-KEY", "LOW", "AndroidManifest.xml", "meta-data com.google.android.geo.API_KEY"},
		{"JRS-SECRET-STRIPE-LIVE-SECRET-KEY", "CRITICAL", "resources.arsc", "string/stripe_key"},
		{"JRS-SECRET-FIREBASE-DATABASE-URL", "LOW", "resources.arsc", "string/firebase_database_url"},
		{"JRS-SECRET-SLACK-WEBHOOK", "MEDIUM", "assets/config.json", ""},
		{"JRS-SECRET-PRIVATE-KEY", "CRITICAL", "assets/config.json", ""},
		{"JRS-SECRET-STRIPE-LIVE-SECRET-KEY", "CRITICAL", "assets/other.dex", ""},
		{"JRS-SECRET-SENDGRID-API-KEY", "CRITICAL", "res/raw/mail.properties", ""},
		{"JRS-SECRET-GITHUB-TOKEN", "CRITICAL", "lib/arm64-v8a/libkeys.so", ""},
	}
	sortGot := func(l []got) {
		slices.SortFunc(l, func(a, b got) int { return strings.Compare(a.path+a.rule, b.path+b.rule) })
	}
	sortGot(gotList)
	sortGot(want)
	if !slices.Equal(gotList, want) {
		t.Errorf("findings:\n got %v\nwant %v", gotList, want)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warnings: %v", res.Warnings)
	}

	for _, f := range res.Findings {
		if f.Category != finding.CategorySecret || !strings.Contains(f.Evidence, "(sha256:") {
			t.Errorf("bad finding: %+v", f)
		}
		for _, secret := range []string{aws, gkey, stripe, hook, sendgrid, gh} {
			if strings.Contains(f.Evidence, secret) {
				t.Errorf("%s evidence leaks the full secret: %s", f.RuleID, f.Evidence)
			}
		}
	}
}

func TestScanPublicValuesShown(t *testing.T) {
	fb := example(t, "firebase-database-url")
	res := scan(t, apkgen.New().DEX("classes.dex", fb, "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj"))
	if len(res.Findings) != 2 {
		t.Fatalf("findings = %+v", res.Findings)
	}
	for _, f := range res.Findings {
		if !strings.HasPrefix(f.Evidence, fb) && !strings.HasPrefix(f.Evidence, "PRIVATE KEY") {
			t.Errorf("public value not shown in full: %s", f.Evidence)
		}
	}
}

func TestScanDeduplicates(t *testing.T) {
	aws := example(t, "aws-access-key-id")
	res := scan(t, apkgen.New().
		DEX("classes.dex", aws, "key="+aws, aws+" "+aws).
		DEX("classes2.dex", aws))
	if len(res.Findings) != 2 {
		t.Errorf("got %d findings, want one per file: %+v", len(res.Findings), res.Findings)
	}
}

func TestScanWarnings(t *testing.T) {
	res := scan(t, apkgen.New().Add("classes.dex", []byte("broken dex file content here")))
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0].Message, "DEX string table") {
		t.Errorf("warnings = %v", res.Warnings)
	}
}

// PEM parsers in libraries (Bouncy Castle, OpenSSL...) carry the private key
// headers as constants: only key material after a header is a finding, and
// different keys get different fingerprints.
func TestScanPrivateKeyNeedsMaterial(t *testing.T) {
	const (
		key1 = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun"
		key2 = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA3Tz2mr7SZiAMfQyuvBjM9OiZ1BjP5CE/Wm/Rr500P"
	)
	res := scan(t, apkgen.New().
		DEX("classes.dex", "-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----").
		Add("assets/a.pem", []byte(key1)).
		Add("assets/b.pem", []byte(key2)))
	var fps []string
	for _, f := range res.Findings {
		if f.Location.Path == "classes.dex" {
			t.Errorf("header without key material reported: %+v", f)
		}
		fps = append(fps, f.Evidence)
	}
	if len(fps) != 2 || fps[0] == fps[1] {
		t.Errorf("want two findings with different fingerprints, got %q", fps)
	}
}
