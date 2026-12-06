package manifest

import (
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

func TestMoreRules(t *testing.T) {
	const (
		test   = RuleTestOnly + "/LOW"
		hijack = RuleTaskHijack + "/LOW"
		legacy = RuleLegacyStore + "/LOW"
		links  = RuleWebLinks + "/LOW"
	)
	act := func(attrs, body string) string {
		return `<activity android:name=".A" android:exported="true" ` + attrs + `>` + body + `</activity>`
	}
	web := func(autoVerify, data string) string {
		return `<intent-filter ` + autoVerify + `>
		  <action android:name="android.intent.action.VIEW"/>
		  <category android:name="android.intent.category.DEFAULT"/>
		  <category android:name="android.intent.category.BROWSABLE"/>` + data + `</intent-filter>`
	}
	https := `<data android:scheme="https" android:host="example.com"/>`

	tests := []struct {
		name string
		x    m
		want []string // only the rules of this test
	}{
		{"baseline", m{}, nil},

		{"testOnly", m{app: `android:testOnly="true"`}, []string{test}},
		{"testOnly false", m{app: `android:testOnly="false"`}, nil},

		{"singleTask by name", m{body: act(`android:launchMode="singleTask"`, "")}, []string{hijack}},
		{"singleTask as int", m{body: act(`android:launchMode="2"`, "")}, []string{hijack}},
		{"singleTop", m{body: act(`android:launchMode="singleTop"`, "")}, nil},
		{"singleInstance", m{body: act(`android:launchMode="3"`, "")}, nil},
		{"singleTask, empty activity affinity", m{body: act(`android:launchMode="2" android:taskAffinity=""`, "")}, nil},
		{"singleTask, empty app affinity", m{app: `android:taskAffinity=""`, body: act(`android:launchMode="2"`, "")}, nil},
		{"activity affinity overrides empty app affinity", m{app: `android:taskAffinity=""`, body: act(`android:launchMode="2" android:taskAffinity="com.example.x"`, "")}, []string{hijack}},
		{"reparenting on the activity", m{body: act(`android:allowTaskReparenting="true"`, "")}, []string{hijack}},
		{"reparenting on the application", m{app: `android:allowTaskReparenting="true"`, body: act("", "")}, []string{hijack}},
		{"activity turns reparenting off", m{app: `android:allowTaskReparenting="true"`, body: act(`android:allowTaskReparenting="false"`, "")}, nil},
		{"minSdk 30 is patched", m{minSDK: "30", body: act(`android:launchMode="2"`, "")}, nil},
		{"services are not activities", m{body: `<service android:name=".S" android:exported="false" android:launchMode="2"/>`}, nil},

		{"legacy storage", m{minSDK: "26", targetSDK: "29", app: `android:requestLegacyExternalStorage="true"`}, []string{legacy}},
		{"legacy storage, target 34 (ignored on Android 11+)", m{app: `android:requestLegacyExternalStorage="true"`}, nil},
		{"legacy storage, target 28 (flag unknown)", m{targetSDK: "28", app: `android:requestLegacyExternalStorage="true"`}, nil},
		{"legacy storage false", m{app: `android:requestLegacyExternalStorage="false"`}, nil},

		{"web link without autoVerify", m{body: act("", web("", https))}, []string{links}},
		{"web link with autoVerify", m{body: act("", web(`android:autoVerify="true"`, https))}, nil},
		{"http link, scheme and host in separate data", m{body: act("", web("", `<data android:scheme="http"/><data android:host="example.com"/>`))}, []string{links}},
		{"custom scheme", m{body: act("", web("", `<data android:scheme="myapp" android:host="open"/>`))}, nil},
		{"not browsable", m{body: act("", `<intent-filter><action android:name="android.intent.action.VIEW"/><data android:scheme="https"/></intent-filter>`)}, nil},
		{"minSdk 31 verifies by default", m{minSDK: "31", body: act("", web("", https))}, nil},
		{"any host", m{body: act("", web("", `<data android:scheme="https"/>`))}, nil},
		{"host *", m{body: act("", web("", `<data android:scheme="https" android:host="*"/>`))}, nil},
		{"wildcard subdomains", m{body: act("", web("", `<data android:scheme="https" android:host="*.example.com"/>`))}, []string{links}},
		{"two filters, one finding", m{body: act("", web("", https)+web("", `<data android:scheme="https" android:host="b.example.com"/>`))}, []string{links}},
	}
	ours := []string{RuleTestOnly, RuleTaskHijack, RuleLegacyStore, RuleWebLinks}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := analyze(t, apkgen.New().Manifest(t, tt.x.xml()))
			var got []string
			for _, s := range summary(res.Findings) {
				if slices.Contains(ours, strings.Split(s, "/")[0]) {
					got = append(got, s)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestMoreRulesDetails(t *testing.T) {
	act := func(name, attrs string) string {
		return `<activity android:name="` + name + `" android:exported="false" ` + attrs + `/>`
	}
	var body string
	for _, n := range []string{".A", ".B", ".C", ".D", ".E", ".F", ".G"} {
		body += act(n, `android:launchMode="2"`)
	}
	body += `<activity android:name=".Links" android:exported="true">
	  <intent-filter>
	    <action android:name="android.intent.action.VIEW"/>
	    <category android:name="android.intent.category.BROWSABLE"/>
	    <data android:scheme="https" android:host="a.example.com"/>
	    <data android:scheme="https" android:host="b.example.com"/>
	  </intent-filter>
	  <intent-filter>
	    <action android:name="android.intent.action.VIEW"/>
	    <category android:name="android.intent.category.BROWSABLE"/>
	    <data android:scheme="https"/>
	  </intent-filter>
	</activity>`
	res := analyze(t, apkgen.New().Manifest(t, m{minSDK: "21", targetSDK: "29", app: `android:requestLegacyExternalStorage="true"`, body: body}.xml()))
	byRule := map[string]finding.Finding{}
	for _, f := range res.Findings {
		byRule[f.RuleID] = f
	}

	h := byRule[RuleTaskHijack]
	for _, want := range []string{"7 activities", "com.example.app.A, com.example.app.B", "and 2 more", "minSdkVersion 21", `taskAffinity=""`} {
		if !strings.Contains(h.Title+" "+h.Description, want) {
			t.Errorf("task hijacking finding lacks %q: %s / %s", want, h.Title, h.Description)
		}
	}
	if !strings.HasPrefix(h.Location.Detail, "activity com.example.app.A") {
		t.Errorf("task hijacking location = %q", h.Location.Detail)
	}

	l := byRule[RuleWebLinks]
	if !strings.Contains(l.Description, "for a.example.com, b.example.com without") {
		t.Errorf("web links description = %s", l.Description)
	}
	if !strings.Contains(byRule[RuleLegacyStore].Description, "targetSdkVersion is 29") {
		t.Errorf("legacy storage description = %s", byRule[RuleLegacyStore].Description)
	}
}

func TestPermissions(t *testing.T) {
	x := m{top: `
	  <uses-permission android:name="android.permission.INTERNET"/>
	  <uses-permission android:name="android.permission.CAMERA"/>
	  <uses-permission-sdk-23 android:name="android.permission.ACCESS_FINE_LOCATION"/>
	  <uses-permission android:name="android.permission.CAMERA"/>
	  <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/>
	  <uses-permission android:name="com.example.CUSTOM" android:maxSdkVersion="28"/>
	  <uses-permission/>`}
	res := analyze(t, apkgen.New().Manifest(t, x.xml()))
	got := Classify(res.Manifest.UsesPermissions)
	want := []finding.Permission{
		{Name: "android.permission.INTERNET"},
		{Name: "android.permission.CAMERA", Protection: finding.PermissionDangerous},
		{Name: "android.permission.ACCESS_FINE_LOCATION", Protection: finding.PermissionDangerous},
		{Name: "android.permission.SYSTEM_ALERT_WINDOW", Protection: finding.PermissionSpecial},
		{Name: "com.example.CUSTOM"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("permissions:\n got %v\nwant %v", got, want)
	}
}
