package secrets

import (
	"bytes"
	"net/netip"
	"path"
	"strings"
)

// maxURLs bounds the distinct hosts recorded per package.
const maxURLs = 10_000

// maxURLLen truncates the URLs kept as evidence.
const maxURLLen = 200

// URL is a cleartext (http://) URL found in the package, recorded once
// per host, at its first location.
type URL struct {
	URL    string
	Host   string
	Path   string
	Detail string
	// Count is how many times the host was seen.
	Count int
}

var httpPrefix = []byte("http://")

// webCode reports the assets that hold the code of hybrid apps: any
// JavaScript file, and the HTML pages of Cordova (assets/www/) and
// Capacitor (assets/public/) apps. Other HTML assets are mostly help and
// credits pages, whose links open in a browser.
func webCode(name string) bool {
	if !strings.HasPrefix(name, "assets/") {
		return false
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".js", ".mjs":
		return true
	case ".html", ".htm":
		return strings.HasPrefix(name, "assets/www/") || strings.HasPrefix(name, "assets/public/")
	}
	return false
}

// findURLs records the http:// URLs in str.
func (s *scanner) findURLs(str []byte, path, detail string) {
	for {
		i := bytes.Index(str, httpPrefix)
		if i < 0 {
			return
		}
		str = str[i+len(httpPrefix):]
		end := 0
		for end < len(str) && urlByte(str[end]) {
			end++
		}
		rest := string(str[:end])
		str = str[end:]
		host, ok := urlHost(rest)
		if !ok {
			continue
		}
		if u, seen := s.urls[host]; seen {
			u.Count++
			continue
		}
		if len(s.urls) >= maxURLs {
			continue
		}
		full := "http://" + rest
		if len(full) > maxURLLen {
			full = full[:maxURLLen] + "..."
		}
		u := &URL{URL: full, Host: host, Path: path, Detail: detail, Count: 1}
		s.urls[host] = u
		s.urlOrder = append(s.urlOrder, u)
	}
}

// urlByte reports whether b can appear in a URL: RFC 3986 characters,
// without the ones that usually delimit URLs in text and code (quotes,
// parentheses and brackets).
func urlByte(b byte) bool {
	switch {
	case 'a' <= b && b <= 'z', 'A' <= b && b <= 'Z', '0' <= b && b <= '9':
		return true
	}
	return strings.IndexByte("-._~:/?#@!$&*+;=%", b) >= 0
}

// urlHost extracts and validates the host of a URL without its scheme:
// a DNS name with a top-level domain, or an IPv4 address.
func urlHost(rest string) (string, bool) {
	authority := rest
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		authority = authority[:i]
	}
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		authority = authority[i+1:]
	}
	host := authority
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if len(host) < 4 || len(host) > 253 {
		return "", false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return host, strings.Count(host, ".") == 3
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 || (len(labels) == 2 && labels[0] == "www") {
		// "http://www." followed by code, e.g. "www.style".
		return "", false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", false
			}
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return "", false
	}
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			return "", false
		}
	}
	return host, true
}
