package secrets

import (
	"slices"
	"testing"
)

func TestURLHost(t *testing.T) {
	tests := []struct {
		rest, host string
		ok         bool
	}{
		{"api.acme.net/v1/items?q=1", "api.acme.net", true},
		{"API.Acme.NET.:8080/x", "api.acme.net", true},
		{"user:pass@files.acme.net/x", "files.acme.net", true},
		{"203.0.113.7:81/feed", "203.0.113.7", true},
		{"%s/path", "", false},
		{"", "", false},
		{"localhost:8080", "", false}, // no dot
		{"www.style", "", false},      // "http://www." + code
		{"a.b.c1", "", false},         // numeric TLD
		{"-bad-.acme.net", "", false}, // label with hyphens at the ends
		{"acme..net", "", false},      // empty label
		{"10.0.0", "", false},         // not a full IPv4 address
		{"xn--bcher-kva.example/", "xn--bcher-kva.example", true},
	}
	for _, tt := range tests {
		host, ok := urlHost(tt.rest)
		if host != tt.host || ok != tt.ok {
			t.Errorf("urlHost(%q) = %q, %v; want %q, %v", tt.rest, host, ok, tt.host, tt.ok)
		}
	}
}

func TestFindURLs(t *testing.T) {
	s := &scanner{urls: map[string]*URL{}}
	s.findURLs([]byte(`fetch("http://api.acme.net/v1?x=1") + 'http://cdn.acme.net/a.js' http://api.acme.net/v2 https://secure.acme.net`), "classes.dex", "")
	s.findURLs([]byte(`http://api.acme.net/v3`), "assets/www/app.js", "")
	if len(s.urlOrder) != 2 {
		t.Fatalf("urls = %+v", s.urlOrder)
	}
	first := s.urlOrder[0]
	if first.Host != "api.acme.net" || first.URL != "http://api.acme.net/v1?x=1" || first.Path != "classes.dex" || first.Count != 3 {
		t.Errorf("first = %+v", *first)
	}
	if s.urlOrder[1].URL != "http://cdn.acme.net/a.js" {
		t.Errorf("second = %+v", *s.urlOrder[1])
	}
}

func TestWebCode(t *testing.T) {
	for name, want := range map[string]bool{
		"assets/www/index.html":       true,
		"assets/public/index.htm":     true,
		"assets/help/about.html":      false,
		"assets/vendor/lib.min.js":    true,
		"assets/index.android.bundle": false,
		"res/raw/page.js":             false,
		"classes.dex":                 false,
	} {
		if got := webCode(name); got != want {
			t.Errorf("webCode(%q) = %v", name, got)
		}
	}
}

func FuzzFindURLs(f *testing.F) {
	f.Add([]byte("x http://api.acme.net/v1?q=1 http://"))
	f.Add([]byte("http://user@:@[::1]:80/"))
	f.Fuzz(func(t *testing.T, b []byte) {
		s := &scanner{urls: map[string]*URL{}}
		s.findURLs(b, "classes.dex", "")
		for _, u := range s.urlOrder {
			if len(u.URL) > maxURLLen+len("...") || u.Host == "" {
				t.Fatalf("bad URL %+v", u)
			}
		}
	})
}

func TestURLsInComments(t *testing.T) {
	const js = `/*!
 * EventEmitter v4 - http://licence.example.org/
 */
var a = "image/*", b = 'http://api.acme.net/v1';
/*! Bundled license information:
  (*!
  Copyright (c) Someone (http://author.example.com)
  *)
*/
fetch("http://cdn.acme.net/x", {headers: {Accept: "*/*"}}); // see http://docs.example.net
x = 1; /* http://inline.example.net */ y("http://after.acme.net");
  // http://line.example.net
z("http://ws.acme.net//path")`
	for _, tt := range []struct {
		path string
		want []string
	}{
		{"assets/www/app.js", []string{"api.acme.net", "cdn.acme.net", "after.acme.net", "ws.acme.net"}},
		// Comments are only recognized in web code.
		{"classes.dex", []string{"licence.example.org", "api.acme.net", "author.example.com", "cdn.acme.net",
			"docs.example.net", "inline.example.net", "after.acme.net", "line.example.net", "ws.acme.net"}},
	} {
		s := &scanner{urls: map[string]*URL{}}
		s.findURLs([]byte(js), tt.path, "")
		var got []string
		for _, u := range s.urlOrder {
			got = append(got, u.Host)
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: hosts %q, want %q", tt.path, got, tt.want)
		}
	}
}
