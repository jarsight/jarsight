package inventory

import (
	"path"
	"strings"

	"github.com/jarsight/jarsight/internal/finding"
)

// propertiesGroups maps the "client" name prefixes found in root
// *.properties files to Maven group IDs.
var propertiesGroups = []struct {
	prefix, group string
}{
	{"play-services-", "com.google.android.gms"},
	{"firebase-", "com.google.firebase"},
	{"transport-", "com.google.android.datatransport"},
}

// playCoreClients are the Play Core libraries (com.google.android.play),
// whose "client" names have no common prefix.
var playCoreClients = map[string]bool{
	"core": true, "core-common": true, "core-ktx": true,
	"review": true, "review-ktx": true,
	"app-update": true, "app-update-ktx": true,
	"asset-delivery": true, "asset-delivery-ktx": true,
	"feature-delivery": true, "feature-delivery-ktx": true,
	"integrity": true,
}

// rootProperties reads the <client>.properties files that Google libraries
// place at the root of the APK, e.g. play-services-basement.properties:
//
//	version=18.4.0
//	client=play-services-basement
//	play-services-basement_client=18.4.0
//
// Google Play services still ship them. Firebase stopped between 19.3.0 and
// 20.4.2, and Data Transport between 3.0.0 and 3.2.0, so only older
// versions of those are found here; newer ones need code-level detection.
func (c *collector) rootProperties() {
	files := c.pkg.Match(func(name string) bool {
		return !strings.Contains(name, "/") && strings.HasSuffix(name, ".properties")
	})
	for _, e := range files {
		data, ok := c.read(e)
		if !ok {
			continue
		}
		props := parseProperties(string(data))
		client, version := props["client"], props["version"]
		if client == "" || version == "" {
			continue // some other properties file
		}
		if !validVersion(version) {
			c.warn(e.Name, "invalid version %q", truncate(version, 40))
			continue
		}
		if base := strings.TrimSuffix(path.Base(e.Name), ".properties"); base != client {
			c.warn(e.Name, "client %q does not match the file name", truncate(client, 60))
		}
		group := ""
		conf := finding.ConfidenceHigh
		for _, g := range propertiesGroups {
			if strings.HasPrefix(client, g.prefix) {
				group = g.group
				break
			}
		}
		if playCoreClients[client] {
			group = "com.google.android.play"
		}
		if group == "" {
			conf = finding.ConfidenceMedium // version is reliable, coordinates are not
		}
		c.add(group, client, version, MethodProperties, e.Name, conf)
	}
}

// parseProperties parses the simple subset of the Java properties format
// these files use: "key=value" or "key: value" lines, '#' and '!'
// comments. Later keys override earlier ones.
func parseProperties(s string) map[string]string {
	out := map[string]string{}
	for line := range strings.Lines(s) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		i := strings.IndexAny(line, "=:")
		if i <= 0 {
			continue
		}
		out[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+1:])
	}
	return out
}
