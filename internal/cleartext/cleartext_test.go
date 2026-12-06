package cleartext

import (
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/rules/rulestest"
	"github.com/jarsight/jarsight/internal/secrets"
)

func TestIgnored(t *testing.T) {
	tests := []struct {
		url  string
		want bool
	}{
		{"http://api.acme.net/v1", false},
		{"http://203.0.113.7/feed", false},
		{"http://127.0.0.1:8080/", true},
		{"http://192.168.1.1/", true},
		{"http://100.112.45.106/", true}, // CGNAT
		{"http://printer.local/", true},
		{"http://nextcloud.example.com/", true},
		{"http://schemas.android.com/apk/res/android", true},
		{"http://www.w3.org/2000/svg", true},
		{"http://www.slf4j.org/codes.html#StaticLoggerBinder", true},
		{"http://acme.net/ns/1.0", true},
		{"http://acme.net/xml/schema", true},
		{"http://acme.net/dtd/doc.dtd", true},
		{"http://acme.net/2005/Atom", true},
		{"http://acme.net/licenses/LICENSE-2.0", true},
		{"http://openid.net/specs/connect/1.0/issuer", true},
		{"http://play.google.com/store/apps/details?id=x", true},
		{"http://www.amazon.com/gp/mas/dl/android?p=x", true},
		{"http://www.amazon.com/gp/product/x", false},
		{"http://acme.net/inspector/x", false}, // "spec" only as a path segment
		{"http://unlicense.org/", true},
		{"http://notgithub.com/x", false}, // not a subdomain of github.com
	}
	for _, tt := range tests {
		host := strings.SplitN(strings.TrimPrefix(tt.url, "http://"), "/", 2)[0]
		host = strings.SplitN(host, ":", 2)[0]
		if got := ignored(host, tt.url); got != tt.want {
			t.Errorf("ignored(%q) = %v", tt.url, got)
		}
	}
}

func TestCheck(t *testing.T) {
	urls := []secrets.URL{
		{URL: "http://schemas.android.com/apk/res/android", Host: "schemas.android.com", Path: "classes.dex"},
		{URL: "http://api.acme.net/v1", Host: "api.acme.net", Path: "classes2.dex", Count: 2},
		{URL: "http://cdn.acme.net/a.js", Host: "cdn.acme.net", Path: "assets/www/app.js"},
		{URL: "http://blocked.acme.net/", Host: "blocked.acme.net", Path: "classes.dex"},
	}
	all := func(string) bool { return true }
	someBlocked := func(h string) bool { return h != "blocked.acme.net" }
	none := func(string) bool { return false }

	if f := Check(urls, none); f != nil {
		t.Errorf("finding with cleartext blocked: %+v", f)
	}
	f := Check(urls, someBlocked)
	rulestest.Check(t, []finding.Finding{*f})
	if f == nil {
		t.Fatal("no finding")
	}
	if f.RuleID != Rule || f.Category != finding.CategoryNetwork || f.Severity != finding.SeverityLow {
		t.Errorf("finding = %+v", f)
	}
	if f.Title != "Cleartext HTTP URLs to 2 hosts" || !strings.Contains(f.Description, "for api.acme.net, cdn.acme.net,") {
		t.Errorf("title %q, description %q", f.Title, f.Description)
	}
	if f.Location.Path != "classes2.dex" || f.Evidence != "http://api.acme.net/v1" {
		t.Errorf("location %+v, evidence %q", f.Location, f.Evidence)
	}
	if f := Check(urls, all); f.Title != "Cleartext HTTP URLs to 3 hosts" {
		t.Errorf("title = %q", f.Title)
	}

	var many []secrets.URL
	for _, c := range "abcdefghijkl" {
		h := string(c) + ".acme.net"
		many = append(many, secrets.URL{URL: "http://" + h, Host: h})
	}
	if f := Check(many, all); !strings.Contains(f.Description, "j.acme.net and 2 more") {
		t.Errorf("description = %s", f.Description)
	}
}
