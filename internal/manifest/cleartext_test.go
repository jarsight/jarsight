package manifest

import (
	"testing"

	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

func TestCleartextPermitted(t *testing.T) {
	const nsc = `<network-security-config>
	  <base-config cleartextTrafficPermitted="false"/>
	  <domain-config cleartextTrafficPermitted="true">
	    <domain includeSubdomains="true">acme.net</domain>
	    <domain-config cleartextTrafficPermitted="false">
	      <domain>secure.acme.net</domain>
	    </domain-config>
	  </domain-config>
	  <domain-config>
	    <domain>inherit.org</domain>
	  </domain-config>
	</network-security-config>`
	const defaultNSC = `<network-security-config>
	  <domain-config cleartextTrafficPermitted="true"><domain>legacy.org</domain></domain-config>
	</network-security-config>`

	tests := []struct {
		name string
		apk  func(t *testing.T) *apkgen.APK
		want map[string]bool
	}{
		{"target 34, nothing set", func(t *testing.T) *apkgen.APK { return apkgen.New().Manifest(t, m{}.xml()) },
			map[string]bool{"api.acme.net": false}},
		{"target 27, nothing set", func(t *testing.T) *apkgen.APK { return apkgen.New().Manifest(t, m{targetSDK: "27"}.xml()) },
			map[string]bool{"api.acme.net": true}},
		{"usesCleartextTraffic", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{app: `android:usesCleartextTraffic="true"`}.xml())
		}, map[string]bool{"api.acme.net": true}},
		{"usesCleartextTraffic false, target 27", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{targetSDK: "27", app: `android:usesCleartextTraffic="false"`}.xml())
		}, map[string]bool{"api.acme.net": false}},
		{"network security config", func(t *testing.T) *apkgen.APK { return withNSC(t, m{}, nsc) }, map[string]bool{
			"acme.net":        true,
			"api.acme.net":    true,  // includeSubdomains
			"API.ACME.NET.":   true,  // case and trailing dot
			"secure.acme.net": false, // more specific nested config
			"other.org":       false, // base-config
			"inherit.org":     false, // unset: inherits base-config
			"sub.inherit.org": false,
			"notacme.net":     false,
		}},
		{"config overrides usesCleartextTraffic", func(t *testing.T) *apkgen.APK {
			return withNSC(t, m{app: `android:usesCleartextTraffic="true"`}, defaultNSC)
		}, map[string]bool{"legacy.org": true, "api.acme.net": false}},
		{"config with default base, target 27", func(t *testing.T) *apkgen.APK {
			return withNSC(t, m{targetSDK: "27"}, defaultNSC)
		}, map[string]bool{"api.acme.net": true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := analyze(t, tt.apk(t))
			for host, want := range tt.want {
				if got := res.CleartextPermitted(host); got != want {
					t.Errorf("CleartextPermitted(%q) = %v, want %v", host, got, want)
				}
			}
		})
	}
}
