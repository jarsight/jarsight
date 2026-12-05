package vuln

import (
	"context"
	"os"
	"slices"
	"testing"

	"github.com/jarsight/jarsight/internal/finding"
)

// TestLiveOSV queries the real OSV API. It only runs when JARSIGHT_LIVE_OSV
// is set, so that the normal test suite never uses the network:
//
//	JARSIGHT_LIVE_OSV=1 go test ./internal/vuln -run Live
func TestLiveOSV(t *testing.T) {
	if os.Getenv("JARSIGHT_LIVE_OSV") == "" {
		t.Skip("set JARSIGHT_LIVE_OSV=1 to query api.osv.dev")
	}
	comps := []finding.Component{{Type: finding.ComponentLibrary, Group: "com.squareup.okhttp3", Name: "okhttp",
		Version: "3.12.0", PURL: "pkg:maven/com.squareup.okhttp3/okhttp@3.12.0"}}
	got, err := Lookup(context.Background(), comps, Options{UserAgent: "jarsight-test"})
	if err != nil {
		t.Fatal(err)
	}
	// CVE-2021-0341: certificate hostname verification, fixed in 4.9.2.
	for _, f := range got {
		t.Logf("%s %s %q fixed=%v aliases=%v", f.RuleID, f.Severity, f.Title, f.Vulnerability.FixedVersions, f.Vulnerability.Aliases)
		if slices.Contains(f.Vulnerability.Aliases, "CVE-2021-0341") {
			if f.Severity < finding.SeverityMedium || !slices.Contains(f.Vulnerability.FixedVersions, "4.9.2") {
				t.Errorf("unexpected data for CVE-2021-0341: %+v", f)
			}
			return
		}
	}
	t.Errorf("CVE-2021-0341 not reported for okhttp 3.12.0")
}
