package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/cleartext"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

// http:// URLs are reported only for hosts the app's policy lets it reach
// in cleartext, including URLs found in split APKs.
func TestCleartextURLs(t *testing.T) {
	manifest := func(app string) string {
		return `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
		  <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>
		  <application android:allowBackup="false" ` + app + `/></manifest>`
	}
	split := apkgen.New().Manifest(t, splitManifest("com.example.app", "feature")).
		DEX("classes.dex", "http://feature.acme.net/api").Bytes(t)

	tests := []struct {
		name  string
		app   string
		files []string
		want  string // hosts in the finding's description, "" for none
	}{
		{"blocked by default", "", []string{"base.apk"}, ""},
		{"permitted", `android:usesCleartextTraffic="true"`, []string{"base.apk"}, "for api.acme.net,"},
		{"with a split", `android:usesCleartextTraffic="true"`, []string{"base.apk", "split.apk"}, "for api.acme.net, feature.acme.net,"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := apkgen.New().Manifest(t, manifest(tt.app)).
				DEX("classes.dex", "http://api.acme.net/v1", "http://schemas.android.com/apk/res/android").Bytes(t)
			paths := write(t, map[string][]byte{"base.apk": base, "split.apk": split}, tt.files...)
			res, err := Run(context.Background(), paths, Options{Offline: true})
			if err != nil {
				t.Fatal(err)
			}
			var got *finding.Finding
			for i, f := range res.Findings {
				if f.RuleID == cleartext.Rule {
					got = &res.Findings[i]
				}
			}
			switch {
			case tt.want == "" && got != nil:
				t.Errorf("unexpected finding: %+v", got)
			case tt.want != "" && (got == nil || !strings.Contains(got.Description, tt.want)):
				t.Errorf("finding = %+v, want hosts %q", got, tt.want)
			}
			if got != nil && got.Location.Path != "base.apk!classes.dex" && len(tt.files) > 1 {
				t.Errorf("location = %+v", got.Location)
			}
		})
	}
}
