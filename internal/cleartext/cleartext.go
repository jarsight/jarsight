// Package cleartext reports the servers an app may reach over cleartext
// HTTP: http:// URLs found in its code, resources and assets, for hosts its
// network security policy does not block.
//
// URLs alone are a weak signal: libraries are full of http:// links to
// documentation, specifications and XML namespaces that are never fetched.
// Only hosts the app is allowed to reach in cleartext are reported, and
// well-known non-network hosts are left out (see ignore.go).
package cleartext

import (
	"fmt"
	"strings"

	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/secrets"
)

// Rule is the identifier of the check.
const Rule = "JRS-NETWORK-001"

// maxListed is how many hosts the finding names.
const maxListed = 10

// Check returns a finding listing the hosts of urls that permitted
// allows in cleartext, or nil if there are none. prefix is prepended to
// the location paths (for split APKs).
func Check(urls []secrets.URL, permitted func(host string) bool) *finding.Finding {
	var hosts []secrets.URL
	for _, u := range urls {
		if ignored(u.Host, u.URL) || !permitted(u.Host) {
			continue
		}
		hosts = append(hosts, u)
	}
	if len(hosts) == 0 {
		return nil
	}
	names := make([]string, 0, maxListed)
	for _, u := range hosts[:min(len(hosts), maxListed)] {
		names = append(names, u.Host)
	}
	list := strings.Join(names, ", ")
	if len(hosts) > maxListed {
		list += fmt.Sprintf(" and %d more", len(hosts)-maxListed)
	}
	first := hosts[0]
	what := "1 host"
	if len(hosts) > 1 {
		what = fmt.Sprintf("%d hosts", len(hosts))
	}
	return &finding.Finding{
		RuleID:   Rule,
		Category: finding.CategoryNetwork,
		Severity: finding.SeverityLow,
		Title:    fmt.Sprintf("Cleartext HTTP URLs to %s", what),
		Description: fmt.Sprintf("The app contains http:// URLs for %s, and its network security policy allows cleartext "+
			"traffic to them. Whatever the app sends to or loads from these URLs can be read and modified on the "+
			"network. Use https://, or block cleartext traffic so that such requests fail. Some URLs may be unused "+
			"(e.g. in a library): check where they are used.", list),
		Location:   finding.Location{Path: first.Path, Detail: first.Detail},
		Evidence:   first.URL,
		CWE:        []string{"CWE-319"},
		References: []string{"https://developer.android.com/privacy-and-security/risks/cleartext-communications"},
	}
}
