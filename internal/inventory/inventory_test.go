package inventory

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

func collect(t *testing.T, a *apkgen.APK) *Result {
	t.Helper()
	pkg, err := apk.Open(a.WriteFile(t), apk.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pkg.Close() })
	return Collect(pkg)
}

// purls returns the PURLs of the components, in order.
func purls(cs []finding.Component) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.PURL
	}
	return out
}

func TestCollect(t *testing.T) {
	tests := []struct {
		name         string
		files        map[string]string
		want         []string // PURLs, sorted by group/name/version
		wantWarnings []string // substrings
	}{
		{
			name: "AndroidX and Material version files",
			files: map[string]string{
				"META-INF/androidx.core_core.version":                       "1.13.0\n",
				"META-INF/androidx.lifecycle_lifecycle-runtime-ktx.version": "2.8.4",
				"META-INF/com.google.android.material_material.version":     " 1.12.0 \r\n",
				"META-INF/androidx.compose.ui_ui-tooling-preview.version":   "1.7.0-beta01",
				"META-INF/MANIFEST.MF":                                      "Manifest-Version: 1.0",
				"META-INF/versions/9/module-info.version":                   "9",
				"assets/META-INF/androidx.fake_fake.version":                "1.0.0",
				"META-INF/kotlinx_coroutines_core.version":                  "1.8.1",
				// Written by a bug in some AndroidX builds.
				"META-INF/androidx.lifecycle_lifecycle-process.version": "task ':lifecycle:lifecycle-process:writeVersionFile' property 'version'\n",
			},
			want: []string{
				"pkg:maven/androidx.compose.ui/ui-tooling-preview@1.7.0-beta01",
				"pkg:maven/androidx.core/core@1.13.0",
				"pkg:maven/androidx.lifecycle/lifecycle-process",
				"pkg:maven/androidx.lifecycle/lifecycle-runtime-ktx@2.8.4",
				"pkg:maven/com.google.android.material/material@1.12.0",
				"pkg:maven/org.jetbrains.kotlinx/kotlinx-coroutines-core@1.8.1",
			},
		},
		{
			name: "Play services and Firebase properties",
			files: map[string]string{
				// Exact format shipped by play-services-basement 18.4.0,
				// firebase-common 19.3.0 and transport-api 3.0.0.
				"play-services-basement.properties": "version=18.4.0\nclient=play-services-basement\nplay-services-basement_client=18.4.0\n",
				"firebase-common.properties":        "version=19.3.0\nclient=firebase-common\nfirebase-common_client=19.3.0\n",
				"transport-api.properties":          "version=3.0.0\nclient=transport-api\ntransport-api_client=3.0.0\n",
				// Play Core, with no common client prefix.
				"core-common.properties": "version=2.0.2\nclient=core-common\ncore-common_client=2.0.2\n",
				"review.properties":      "version=2.0.1\nclient=review\nreview_client=2.0.1\n",
				"variant.properties":     "# hand-written\nversion = 1.2.3\nclient: variant\n",
				"build-data.properties":  "fingerprint=abc\nbuild_number=1",
				"res/raw/x.properties":   "version=1.0\nclient=play-services-ads",
			},
			want: []string{
				"pkg:generic/variant@1.2.3",
				"pkg:maven/com.google.android.datatransport/transport-api@3.0.0",
				"pkg:maven/com.google.android.gms/play-services-basement@18.4.0",
				"pkg:maven/com.google.android.play/core-common@2.0.2",
				"pkg:maven/com.google.android.play/review@2.0.1",
				"pkg:maven/com.google.firebase/firebase-common@19.3.0",
			},
		},
		{
			name: "unknown properties client keeps version with generic coordinates",
			files: map[string]string{
				"some-sdk.properties": "version=4.2.0\nclient=some-sdk",
			},
			want: []string{"pkg:generic/some-sdk@4.2.0"},
		},
		{
			name: "invalid and suspicious files",
			files: map[string]string{
				"META-INF/nodots_core.version":          "1.0.0",
				"META-INF/androidx.core_core.version":   "not a version <script>",
				"META-INF/androidx.empty_empty.version": "",
				"play-services-ads.properties":          "version=../../etc\nclient=play-services-ads",
				"play-services-tasks.properties":        "version=18.1.0\nclient=play-services-base",
				"META-INF/.weird_x.version":             "1.0",
			},
			want: []string{"pkg:maven/com.google.android.gms/play-services-base@18.1.0"},
			wantWarnings: []string{
				"unrecognized library version file name",
				"invalid version",
				"invalid version",
				"invalid version",
				"does not match the file name",
				"unrecognized library version file name",
			},
		},
		{
			name: "duplicates merge evidence",
			files: map[string]string{
				"META-INF/com.google.android.gms_play-services-basement.version": "18.3.0",
				"play-services-basement.properties":                              "version=18.3.0\nclient=play-services-basement",
			},
			want: []string{"pkg:maven/com.google.android.gms/play-services-basement@18.3.0"},
		},
		{
			name:  "empty package",
			files: map[string]string{"res/drawable/icon.png": "PNG"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := apkgen.New()
			for _, name := range slices.Sorted(maps.Keys(tt.files)) {
				a.Add(name, []byte(tt.files[name]))
			}
			res := collect(t, a)
			if got := purls(res.Components); !slices.Equal(got, tt.want) {
				t.Errorf("components:\n got %v\nwant %v", got, tt.want)
			}
			var msgs []string
			for _, w := range res.Warnings {
				msgs = append(msgs, w.Message)
			}
			if len(msgs) != len(tt.wantWarnings) {
				t.Fatalf("warnings = %q, want %d", msgs, len(tt.wantWarnings))
			}
			for _, want := range tt.wantWarnings {
				if !slices.ContainsFunc(msgs, func(m string) bool { return strings.Contains(m, want) }) {
					t.Errorf("warnings %q do not mention %q", msgs, want)
				}
			}
		})
	}
}

func TestEvidence(t *testing.T) {
	res := collect(t, apkgen.New().
		Add("META-INF/com.google.android.gms_play-services-basement.version", []byte("18.3.0")).
		Add("play-services-basement.properties", []byte("version=18.3.0\nclient=play-services-basement")).
		Add("other-sdk.properties", []byte("version=1.0\nclient=other-sdk")))

	if len(res.Components) != 2 {
		t.Fatalf("got %d components", len(res.Components))
	}
	byName := map[string]finding.Component{}
	for _, c := range res.Components {
		byName[c.Name] = c
	}
	gms := byName["play-services-basement"]
	if gms.Type != finding.ComponentLibrary || gms.Group != "com.google.android.gms" || gms.Name != "play-services-basement" || gms.Version != "18.3.0" {
		t.Errorf("component = %+v", gms)
	}
	want := []finding.Evidence{
		{Method: MethodMetaInfVersion, Path: "META-INF/com.google.android.gms_play-services-basement.version", Confidence: finding.ConfidenceHigh},
		{Method: MethodProperties, Path: "play-services-basement.properties", Confidence: finding.ConfidenceHigh},
	}
	if !slices.Equal(gms.Evidence, want) {
		t.Errorf("evidence = %+v, want %+v", gms.Evidence, want)
	}
	if other := byName["other-sdk"]; len(other.Evidence) != 1 || other.Evidence[0].Confidence != finding.ConfidenceMedium || other.Group != "" {
		t.Errorf("unknown client = %+v", other)
	}
}

func TestLargeMetadataSkipped(t *testing.T) {
	res := collect(t, apkgen.New().Add("META-INF/androidx.core_core.version", []byte(strings.Repeat("1", maxMetadataSize+1))))
	if len(res.Components) != 0 || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0].Message, "too large") {
		t.Errorf("components=%v warnings=%v", res.Components, res.Warnings)
	}
}

func TestParseProperties(t *testing.T) {
	got := parseProperties("# c\n! c\n\n a = 1 \nb:2\nc=x=y\n=nokey\nflag\nb=3\r\n")
	want := map[string]string{"a": "1", "b": "3", "c": "x=y"}
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestSplitCoordinates(t *testing.T) {
	tests := []struct {
		in         string
		group, art string
		ok         bool
	}{
		{"androidx.core_core", "androidx.core", "core", true},
		{"androidx.compose.ui_ui_test", "androidx.compose.ui", "ui_test", true},
		{"kotlinx_coroutines_android", "org.jetbrains.kotlinx", "kotlinx-coroutines-android", true},
		{"kotlinx_coroutines_slf4j", "org.jetbrains.kotlinx", "kotlinx-coroutines-slf4j", true},
		{"kotlinx_coroutines_play_services", "org.jetbrains.kotlinx", "kotlinx-coroutines-play-services", true},
		{"kotlinx_coroutines_", "", "", false},
		{"nounderscore", "", "", false},
		{"nodots_core", "", "", false},
		{"androidx.core_", "", "", false},
		{".bad_x", "", "", false},
	}
	for _, tt := range tests {
		g, a, ok := splitCoordinates(tt.in)
		if g != tt.group || a != tt.art || ok != tt.ok {
			t.Errorf("splitCoordinates(%q) = %q, %q, %v; want %q, %q, %v", tt.in, g, a, ok, tt.group, tt.art, tt.ok)
		}
	}
}
