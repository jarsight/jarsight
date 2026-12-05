package finding

import "strings"

// MavenPURL returns the package URL of a Maven artifact,
// e.g. pkg:maven/com.squareup.okhttp3/okhttp@4.12.0.
// The version is omitted when empty.
func MavenPURL(group, artifact, version string) string {
	return buildPURL("maven", group, artifact, version)
}

// GenericPURL returns a generic package URL, used for native libraries,
// e.g. pkg:generic/openssl@3.0.13.
func GenericPURL(name, version string) string {
	return buildPURL("generic", "", name, version)
}

// NPMPURL returns an npm package URL, e.g. pkg:npm/jquery@3.7.1 or
// pkg:npm/%40angular/core@17.0.0 for a scoped package.
func NPMPURL(name, version string) string {
	if scope, pkg, ok := strings.Cut(name, "/"); ok && strings.HasPrefix(scope, "@") {
		return buildPURL("npm", scope, pkg, version)
	}
	return buildPURL("npm", "", name, version)
}

func buildPURL(typ, namespace, name, version string) string {
	var b strings.Builder
	b.WriteString("pkg:")
	b.WriteString(typ)
	b.WriteByte('/')
	if namespace != "" {
		b.WriteString(escapePURL(namespace))
		b.WriteByte('/')
	}
	b.WriteString(escapePURL(name))
	if version != "" {
		b.WriteByte('@')
		b.WriteString(escapePURL(version))
	}
	return b.String()
}

// escapePURL percent-encodes every byte that is not an unreserved
// character (RFC 3986), as the PURL specification requires.
func escapePURL(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isUnreserved(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&0x0f])
	}
	return b.String()
}

func isUnreserved(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		c == '-' || c == '.' || c == '_' || c == '~'
}
