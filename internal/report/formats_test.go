package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/jarsight/jarsight/internal/finding"
)

// withVulns extends the sample with two vulnerability findings, one of
// them on two components.
func withVulns() *finding.Result {
	res := sample()
	res.Components = append(res.Components,
		finding.Component{Type: finding.ComponentLibrary, Group: "com.example", Name: "lib", Version: "1.0",
			PURL: "pkg:maven/com.example/lib@1.0"},
		finding.Component{Type: finding.ComponentNative, Name: "openssl", Version: "1.1.1w",
			PURL: "pkg:generic/openssl@1.1.1w", CPE: "cpe:2.3:a:openssl:openssl:1.1.1w:*:*:*:*:*:*:*"})
	vuln := func(id, purl string, sev finding.Severity, vector string, score float64) finding.Finding {
		return finding.Finding{
			RuleID: id, Category: finding.CategoryVulnerability, Severity: sev, Title: "Title of " + id,
			Description: "Details of " + id, Location: finding.Location{Path: "classes.dex", Detail: purl},
			Evidence: "evidence", References: []string{"https://osv.dev/vulnerability/" + id}, CWE: []string{"CWE-295"},
			Vulnerability: &finding.Vulnerability{ID: id, Aliases: []string{"CVE-2099-1"}, ComponentRef: purl,
				FixedVersions: []string{"4.9.2"}, CVSSVector: vector, CVSSScore: score},
		}
	}
	res.Findings = append(res.Findings,
		vuln("TEST-A", "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0", finding.SeverityHigh, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
		vuln("TEST-A", "pkg:maven/com.example/lib@1.0", finding.SeverityHigh, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
		vuln("TEST-B", "pkg:maven/com.example/lib@1.0", finding.SeverityLow, "", 0),
	)
	return res
}

func TestSARIF(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, FormatSARIF, withVulns(), Options{ToolVersion: "0.1.0"}); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name, Version string
					Rules         []struct {
						ID                   string
						HelpURI              string
						DefaultConfiguration struct{ Level string }
						Properties           map[string]any
					}
				}
			}
			Results []struct {
				RuleID              string
				RuleIndex           int
				Level               string
				Message             struct{ Text string }
				Locations           []map[string]any
				PartialFingerprints map[string]string
			}
			Invocations []struct {
				ExecutionSuccessful        bool
				ToolExecutionNotifications []struct{ Level string }
			}
			Properties map[string]any
		}
	}
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("log = %+v", log)
	}
	run := log.Runs[0]
	if run.Tool.Driver.Name != "jarsight" || run.Tool.Driver.Version != "0.1.0" {
		t.Errorf("driver = %+v", run.Tool.Driver)
	}
	if len(run.Results) != 5 || len(run.Tool.Driver.Rules) != 4 {
		t.Fatalf("%d results, %d rules", len(run.Results), len(run.Tool.Driver.Rules))
	}
	fps := map[string]bool{}
	for _, r := range run.Results {
		rule := run.Tool.Driver.Rules[r.RuleIndex]
		if rule.ID != r.RuleID {
			t.Errorf("result %s points to rule %s", r.RuleID, rule.ID)
		}
		if fps[r.PartialFingerprints["jarsight/v1"]] {
			t.Errorf("duplicate fingerprint for %s", r.RuleID)
		}
		fps[r.PartialFingerprints["jarsight/v1"]] = true
		uri := r.Locations[0]["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)["uri"]
		if uri != "app.apk" {
			t.Errorf("uri = %v", uri)
		}
	}
	sev := map[string]any{}
	help := map[string]string{}
	tags := map[string]string{}
	for _, r := range run.Tool.Driver.Rules {
		sev[r.ID] = r.Properties["security-severity"]
		help[r.ID] = r.HelpURI
		tags[r.ID] = fmt.Sprint(r.Properties["tags"])
	}
	if !strings.Contains(tags["JRS-A"], "external/owasp-mas/masvs-storage-1 external/owasp-mas/maswe-0004") ||
		strings.Contains(tags["JRS-B"], "owasp-mas") {
		t.Errorf("tags = %v", tags)
	}
	// Jarsight rules link to their documentation, advisories to OSV.
	if help["JRS-A"] != "https://jarsight.dev/docs/rules/#JRS-A" || help["TEST-A"] != "https://osv.dev/vulnerability/TEST-A" {
		t.Errorf("helpUri = %v", help)
	}
	want := map[string]any{"JRS-A": "8.0", "JRS-B": "2.0", "TEST-A": "7.5", "TEST-B": "2.0"}
	for id, w := range want {
		if sev[id] != w {
			t.Errorf("security-severity of %s = %v, want %v", id, sev[id], w)
		}
	}
	if !strings.Contains(run.Results[0].Message.Text, "Secret (in classes.dex): AKIA…WXYZ") || run.Results[0].Level != "error" {
		t.Errorf("first result = %+v", run.Results[0])
	}
	if n := run.Invocations[0].ToolExecutionNotifications; len(n) != 1 || n[0].Level != "warning" {
		t.Errorf("notifications = %+v", n)
	}
	if run.Properties["notices"] == nil {
		t.Error("notices missing")
	}
}

func TestSARIFThresholdAndEmpty(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, FormatSARIF, withVulns(), Options{MinSeverity: finding.SeverityCritical}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"results": []`) || !strings.Contains(b.String(), `"rules": []`) {
		t.Errorf("empty SARIF must have [] results and rules:\n%s", b.String())
	}
}

func TestArtifactURI(t *testing.T) {
	tests := []struct{ in, want string }{
		{"app.apk", "app.apk"},
		{"./build/app release.apk", "build/app%20release.apk"},
		{"/tmp/app.apk", "file:///tmp/app.apk"},
	}
	for _, tt := range tests {
		if got := artifactURI(tt.in); got != tt.want {
			t.Errorf("artifactURI(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestCycloneDX(t *testing.T) {
	now = func() time.Time { return time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC) }
	newSerial = func() string { return "urn:uuid:00000000-0000-4000-8000-000000000000" }
	t.Cleanup(func() { now, newSerial = time.Now, randomSerial })

	var b bytes.Buffer
	if err := Write(&b, FormatCycloneDX, withVulns(), Options{ToolVersion: "0.1.0", MinSeverity: finding.SeverityMedium}); err != nil {
		t.Fatal(err)
	}
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(bytes.NewReader(b.Bytes()), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		t.Fatal(err)
	}
	if bom.SpecVersion != cdx.SpecVersion1_6 || bom.BOMFormat != "CycloneDX" || bom.SerialNumber == "" ||
		bom.Metadata.Timestamp != "2026-12-05T10:00:00Z" {
		t.Errorf("header = %s %s %s %s", bom.SpecVersion, bom.BOMFormat, bom.SerialNumber, bom.Metadata.Timestamp)
	}
	app := bom.Metadata.Component
	if app.Name != "com.example" || app.Version != "1.0" || (*app.Hashes)[0].Value != strings.Repeat("ab", 32) || len(*app.Properties) != 7 ||
		(*app.Properties)[3] != (cdx.Property{Name: "jarsight:android:framework", Value: "Cordova"}) ||
		(*app.Properties)[6] != (cdx.Property{Name: "jarsight:android:signingCertificateSha256", Value: strings.Repeat("cd", 32)}) {
		t.Errorf("app = %+v", app)
	}
	if tools := *bom.Metadata.Tools.Components; tools[0].Name != "jarsight" || tools[0].Version != "0.1.0" {
		t.Errorf("tools = %+v", tools)
	}

	comps := *bom.Components
	if len(comps) != 3 {
		t.Fatalf("components = %+v", comps)
	}
	ok := comps[0]
	if ok.BOMRef != ok.PackageURL || ok.Group != "com.squareup.okhttp3" || ok.Evidence == nil ||
		(*ok.Evidence.Occurrences)[0].Location != "classes.dex" ||
		(*(*ok.Evidence.Identity.Identities)[0].Methods)[0].Technique != cdx.EvidenceIdentityTechniqueBinaryAnalysis {
		t.Errorf("okhttp = %+v", ok)
	}
	if comps[2].CPE == "" || comps[2].Type != cdx.ComponentTypeLibrary {
		t.Errorf("openssl = %+v", comps[2])
	}
	deps := *bom.Dependencies
	if len(deps) != 1 || deps[0].Ref != "app" || len(*deps[0].Dependencies) != 3 {
		t.Errorf("dependencies = %+v", deps)
	}

	// TEST-B is LOW, below the threshold; TEST-A affects two components.
	vulns := *bom.Vulnerabilities
	if len(vulns) != 1 {
		t.Fatalf("vulnerabilities = %+v", vulns)
	}
	v := vulns[0]
	r := (*v.Ratings)[0]
	if v.ID != "TEST-A" || len(*v.Affects) != 2 || (*v.Affects)[1].Ref != "pkg:maven/com.example/lib@1.0" ||
		r.Severity != cdx.SeverityHigh || *r.Score != 7.5 || r.Method != cdx.ScoringMethodCVSSv31 ||
		!slices.Equal(*v.CWEs, []int{295}) || (*v.References)[0].Source.Name != "NVD" ||
		v.Recommendation != "Upgrade to 4.9.2 or later." {
		t.Errorf("vulnerability = %+v", v)
	}
	if !strings.Contains(b.String(), "jarsight:notice") {
		t.Error("notices missing")
	}
	// Findings other than vulnerabilities are not in the SBOM.
	if strings.Contains(b.String(), "AKIA") || strings.Contains(b.String(), "Tracker") {
		t.Error("SBOM contains non-vulnerability findings")
	}
}

func TestRandomSerial(t *testing.T) {
	a, b := randomSerial(), randomSerial()
	if a == b || len(a) != len("urn:uuid:")+36 || a[len("urn:uuid:")+14] != '4' {
		t.Errorf("serials %q %q", a, b)
	}
}
