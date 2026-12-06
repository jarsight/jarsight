package cleartext

import (
	"net/netip"
	"regexp"
	"strings"
)

// ignored reports URLs that do not point to a server an app talks to:
// local and reserved names, XML namespaces and schemas, licenses, and
// hosts of specifications and documentation that libraries mention in
// strings (error messages, comments, namespace URIs). The list was built
// from the URLs found in 47 open source apps.
func ignored(host, url string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() ||
			addr.IsMulticast() || sharedAddressSpace.Contains(addr)
	}
	for _, suffix := range reservedSuffixes {
		if host == suffix[1:] || strings.HasSuffix(host, suffix) {
			return true
		}
	}
	for h := host; ; {
		if ignoredHosts[h] {
			return true
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			break
		}
		h = h[i+1:]
	}
	path := ""
	if i := strings.IndexByte(strings.TrimPrefix(url, "http://"), '/'); i >= 0 {
		path = strings.TrimPrefix(url, "http://")[i:]
	}
	return reNonNetworkPath.MatchString(path)
}

// sharedAddressSpace is the carrier-grade NAT range (RFC 6598), also used
// by VPNs such as Tailscale: not reachable from the Internet.
var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// reNonNetworkPath matches the paths of namespace URIs, schemas, DTDs,
// specifications, licenses and app store links (which open in the store).
var reNonNetworkPath = regexp.MustCompile(`(?i)(^/ns(/|$)|/ns/|/xmlns|/schemas?(/|$|[.#-])|\.(dtd|xsd|rng)\b|/dtds?/|^/(19|20)\d\d/|/licen[cs]es?(/|$|[.#-])|^/tr/|/namespaces?(/|$)|/specs?/|^/gp/mas/)`)

// reservedSuffixes are names that never reach the Internet (RFC 2606,
// RFC 6761, RFC 6762) or are used on local networks.
var reservedSuffixes = []string{
	".localhost", ".local", ".test", ".example", ".invalid", ".internal", ".lan", ".home", ".arpa",
	".example.com", ".example.net", ".example.org",
}

// ignoredHosts are matched with their subdomains. They are standards
// bodies, namespace and schema hosts, license sites, and documentation,
// question and short-link sites used in library messages and comments.
var ignoredHosts = map[string]bool{
	// Standards, namespaces and schemas.
	"w3.org": true, "schemas.android.com": true, "ns.adobe.com": true, "xmlpull.org": true,
	"xml.org": true, "purl.org": true, "schemas.microsoft.com": true, "schemas.openxmlformats.org": true,
	"schemas.xmlsoap.org": true, "schema.org": true, "json-schema.org": true, "dashif.org": true,
	"jabber.org": true, "xmpp.org": true, "relaxng.org": true, "iso-relax.org": true, "unicode.org": true,
	"ecma-international.org": true, "opengis.net": true, "georss.org": true, "activitystrea.ms": true,
	"rssnamespace.org": true, "web.resource.org": true, "idpf.org": true, "oasis-open.org": true,
	"openmobilealliance.org": true, "wapforum.org": true, "ietf.org": true, "iana.org": true,
	"freedesktop.org": true, "inkscape.org": true, "sodipodi.sourceforge.net": true, "ns.google.com": true,
	"xml.apache.org": true, "java.sun.com": true, "sun.com": true, "thaiopensource.com": true,
	"xml.gr.jp": true, "calendarserver.org": true, "topografix.com": true, "garmin.com": true,
	"itunes.com": true, "podlove.org": true, "backend.userland.com": true, "my.netscape.com": true,
	"a9.com": true, "scripts.sil.org": true, "aiim.org": true, "khronos.org": true,
	"search.yahoo.com": true, "base.google.com": true, "day.com": true, "apple.com": true,
	// Licenses and projects.
	"apache.org": true, "gnu.org": true, "fsf.org": true, "opensource.org": true,
	"creativecommons.org": true, "opendatacommons.org": true, "mozilla.org": true, "freetype.org": true,
	"unlicense.org": true,
	// App store pages, opened in the store app or a browser.
	"play.google.com": true, "market.android.com": true,
	// Documentation, questions, issue trackers and short links in messages.
	"slf4j.org": true, "logback.qos.ch": true, "stackoverflow.com": true, "stackexchange.com": true,
	"wikipedia.org": true, "crbug.com": true, "fb.me": true, "g.co": true, "goo.gl": true, "bit.ly": true,
	"youtu.be":              true,
	"developer.android.com": true, "code.google.com": true, "groups.google.com": true,
	"msdn.microsoft.com": true, "technet.microsoft.com": true, "jsfiddle.net": true,
	"github.com": true, "github.io": true, "sourceforge.net": true, "freemarker.org": true,
	"docs.python.org": true, "nodejs.org": true, "openjdk.java.net": true, "wiki.apache.org": true,
	"telerik.com": true, "momentjs.com": true, "antlr.org": true, "magelang.com": true,
	"robertpenner.com": true, "easings.net": true, "upshots.org": true, "stuartk.com": true,
	// Project homepages in credits and file metadata.
	"boost.org": true, "pugixml.org": true, "icu-project.org": true, "daemonology.net": true,
	"g-truc.net": true, "oss.sgi.com": true, "alioth.debian.org": true, "khmeros.info": true,
	"droidfonts.com": true, "dejavu-fonts.org": true, "evericons.com": true, "summernote.org": true,
	"jcraft.com": true, "psdev.de": true,
	// Java property names in the form of URLs.
	"javax.xml.xmlconstants": true,
}
