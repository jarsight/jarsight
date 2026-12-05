package finding

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestPURL(t *testing.T) {
	tests := []struct {
		name string
		got  string
		want string
	}{
		{"maven", MavenPURL("com.squareup.okhttp3", "okhttp", "4.12.0"), "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0"},
		{"maven no version", MavenPURL("androidx.core", "core", ""), "pkg:maven/androidx.core/core"},
		{"maven escapes", MavenPURL("g", "a b", "1.0+build@x"), "pkg:maven/g/a%20b@1.0%2Bbuild%40x"},
		{"generic", GenericPURL("openssl", "3.0.13"), "pkg:generic/openssl@3.0.13"},
		{"generic tilde kept", GenericPURL("sqlite", "3.45.0~rc1"), "pkg:generic/sqlite@3.45.0~rc1"},
		{"npm", NPMPURL("jquery", "1.12.4"), "pkg:npm/jquery@1.12.4"},
		{"npm scoped", NPMPURL("@havesource/cordova-plugin-push", "4.0.0"), "pkg:npm/%40havesource/cordova-plugin-push@4.0.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("got %q, want %q", tt.got, tt.want)
			}
		})
	}
}

func sampleResult() Result {
	return Result{
		Findings: []Finding{
			{RuleID: "B", Category: CategorySecret, Severity: SeverityMedium, Location: Location{Path: "x"}},
			{RuleID: "A", Category: CategoryManifest, Severity: SeverityLow, Location: Location{Path: "y"}},
			{RuleID: "C", Category: CategoryManifest, Severity: SeverityCritical, Location: Location{Path: "z"}},
			{RuleID: "A", Category: CategoryManifest, Severity: SeverityMedium, Location: Location{Path: "b", Detail: "2"}},
			{RuleID: "A", Category: CategoryManifest, Severity: SeverityMedium, Location: Location{Path: "b", Detail: "1"}},
			{RuleID: "U", Category: CategoryTracker, Severity: SeverityUnknown},
		},
		Components: []Component{
			{Type: ComponentNative, Name: "openssl", Version: "3.0.13"},
			{Type: ComponentLibrary, Group: "com.squareup.okhttp3", Name: "okhttp", Version: "4.12.0"},
			{Type: ComponentLibrary, Group: "androidx.core", Name: "core", Version: "1.13.0"},
		},
	}
}

func TestResultFilter(t *testing.T) {
	tests := []struct {
		min  Severity
		want int
	}{
		{SeverityUnknown, 6},
		{SeverityLow, 5},
		{SeverityMedium, 4},
		{SeverityHigh, 1},
		{SeverityCritical, 1},
	}
	for _, tt := range tests {
		t.Run(tt.min.String(), func(t *testing.T) {
			r := sampleResult()
			got := r.Filter(tt.min)
			if len(got) != tt.want {
				t.Errorf("Filter(%v) returned %d findings, want %d", tt.min, len(got), tt.want)
			}
			for _, f := range got {
				if f.Severity < tt.min {
					t.Errorf("Filter(%v) kept %v finding", tt.min, f.Severity)
				}
			}
			if len(r.Findings) != 6 {
				t.Error("Filter modified the result")
			}
		})
	}
}

func TestResultSort(t *testing.T) {
	r := sampleResult()
	r.Sort()

	var gotFindings []string
	for _, f := range r.Findings {
		gotFindings = append(gotFindings, f.Severity.String()+"/"+f.RuleID+"/"+f.Location.Path+f.Location.Detail)
	}
	wantFindings := []string{
		"CRITICAL/C/z",
		"MEDIUM/A/b1",
		"MEDIUM/A/b2",
		"MEDIUM/B/x",
		"LOW/A/y",
		"UNKNOWN/U/",
	}
	if !slices.Equal(gotFindings, wantFindings) {
		t.Errorf("finding order:\n got %v\nwant %v", gotFindings, wantFindings)
	}

	var gotComponents []string
	for _, c := range r.Components {
		gotComponents = append(gotComponents, c.Name)
	}
	wantComponents := []string{"core", "okhttp", "openssl"}
	if !slices.Equal(gotComponents, wantComponents) {
		t.Errorf("component order: got %v, want %v", gotComponents, wantComponents)
	}
}

func TestFindingJSON(t *testing.T) {
	f := Finding{
		RuleID:   "JRS-TEST-001",
		Category: CategoryVulnerability,
		Severity: SeverityHigh,
		Title:    "test",
		Location: Location{Path: "classes.dex"},
		Vulnerability: &Vulnerability{
			ID:           "GHSA-aaaa-bbbb-cccc",
			ComponentRef: "pkg:maven/g/a@1",
		},
	}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"severity":"HIGH"`, `"category":"vulnerability"`, `"componentRef":"pkg:maven/g/a@1"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("JSON %s missing %s", b, want)
		}
	}
	for _, absent := range []string{`"evidence"`, `"cwe"`, `"detail"`} {
		if strings.Contains(string(b), absent) {
			t.Errorf("JSON %s should omit empty %s", b, absent)
		}
	}

	var back Finding
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.Severity != SeverityHigh || back.Vulnerability == nil || back.Vulnerability.ID != f.Vulnerability.ID {
		t.Errorf("round trip mismatch: %+v", back)
	}
}

func TestResultIgnore(t *testing.T) {
	r := &Result{Findings: []Finding{
		{RuleID: "JRS-MANIFEST-006"},
		{RuleID: "JRS-MANIFEST-002"},
		{RuleID: "GHSA-aaaa-bbbb-cccc", Vulnerability: &Vulnerability{ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"CVE-2024-0001"}}},
		{RuleID: "GHSA-dddd-eeee-ffff", Vulnerability: &Vulnerability{ID: "GHSA-dddd-eeee-ffff"}},
	}}
	if n := r.Ignore([]string{"jrs-manifest-006", "CVE-2024-0001", "JRS-NOPE"}); n != 2 {
		t.Fatalf("ignored %d, want 2", n)
	}
	var left []string
	for _, f := range r.Findings {
		left = append(left, f.RuleID)
	}
	if want := []string{"JRS-MANIFEST-002", "GHSA-dddd-eeee-ffff"}; !slices.Equal(left, want) {
		t.Errorf("left %v, want %v", left, want)
	}
	if n := r.Ignore(nil); n != 0 {
		t.Errorf("Ignore(nil) = %d", n)
	}
}
