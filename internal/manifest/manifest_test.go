package manifest

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/rules/rulestest"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

// m builds a manifest. Defaults are secure: minSdk 26, targetSdk 34,
// allowBackup=false, no exported components.
type m struct {
	minSDK, targetSDK string // "" means 26/34; "none" omits the attribute; minSDK "-" omits <uses-sdk>
	app               string // extra <application> attributes
	body              string // children of <application>
	top               string // extra children of <manifest>
	noBackupAttr      bool
}

func (x m) xml() string {
	if x.minSDK == "" {
		x.minSDK = "26"
	}
	if x.targetSDK == "" {
		x.targetSDK = "34"
	}
	sdk := "<uses-sdk"
	if x.minSDK != "none" {
		sdk += ` android:minSdkVersion="` + x.minSDK + `"`
	}
	if x.targetSDK != "none" {
		sdk += ` android:targetSdkVersion="` + x.targetSDK + `"`
	}
	sdk += "/>"
	if x.minSDK == "-" {
		sdk = ""
	}
	backup := ` android:allowBackup="false"`
	if x.noBackupAttr {
		backup = ""
	}
	return `<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app" android:versionCode="7" android:versionName="1.0">
  ` + sdk + x.top + `
  <application` + backup + " " + x.app + `>` + x.body + `</application>
</manifest>`
}

func analyze(t *testing.T, a *apkgen.APK) *Result {
	t.Helper()
	pkg, err := apk.Open(a.WriteFile(t), apk.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pkg.Close() })
	res, err := Analyze(pkg)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	rulestest.Check(t, res.Findings)
	return res
}

// summary renders findings as sorted "RULE/SEVERITY" strings.
func summary(fs []finding.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.RuleID + "/" + f.Severity.String()
	}
	slices.Sort(out)
	return out
}

func ref(id uint32) string { return fmt.Sprintf("@0x%08X", id) }

const nscPathTest = "res/xml/network_security_config.xml"

// withNSC returns an APK with the manifest and a network security config
// reachable through resources.arsc.
func withNSC(t *testing.T, x m, nsc string) *apkgen.APK {
	tbl := apkgen.NewTable("com.example.app")
	id := tbl.Add("xml", "network_security_config", apkgen.StrValue(nscPathTest))
	x.app += ` android:networkSecurityConfig="` + ref(id) + `"`
	return apkgen.New().
		Manifest(t, x.xml()).
		Resources(tbl, apkgen.TableOptions{}).
		XML(t, nscPathTest, nsc)
}

func TestRules(t *testing.T) {
	const (
		dbg   = RuleDebuggable + "/HIGH"
		bakL  = RuleAllowBackup + "/LOW"
		bakM  = RuleAllowBackup + "/MEDIUM"
		ctL   = RuleCleartext + "/LOW"
		ctM   = RuleCleartext + "/MEDIUM"
		expL  = RuleExported + "/LOW"
		expM  = RuleExported + "/MEDIUM"
		minL  = RuleMinSDK + "/LOW"
		userH = RuleUserCA + "/HIGH"
		userM = RuleUserCA + "/MEDIUM"
	)
	launcher := `<intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter>`
	viewFilter := `<intent-filter><action android:name="android.intent.action.VIEW"/></intent-filter>`

	tests := []struct {
		name string
		apk  func(t *testing.T) *apkgen.APK
		want []string
	}{
		{"secure baseline", func(t *testing.T) *apkgen.APK { return apkgen.New().Manifest(t, m{}.xml()) }, nil},

		// debuggable
		{"debuggable", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{app: `android:debuggable="true"`}.xml())
		}, []string{dbg}},
		{"debuggable false", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{app: `android:debuggable="false"`}.xml())
		}, nil},
		{"debuggable obfuscated attribute name", func(t *testing.T) *apkgen.APK {
			b, err := apkgen.EncodeAXMLWith(m{app: `android:debuggable="true"`}.xml(),
				apkgen.AXMLOptions{RenameAttrs: map[string]string{"debuggable": "", "allowBackup": "x"}})
			if err != nil {
				t.Fatal(err)
			}
			return apkgen.New().Add(apk.ManifestPath, b)
		}, []string{dbg}},
		{"debuggable through a resource reference", func(t *testing.T) *apkgen.APK {
			tbl := apkgen.NewTable("com.example.app")
			id := tbl.Add("bool", "is_debug", apkgen.BoolValue(true))
			return apkgen.New().Manifest(t, m{app: `android:debuggable="` + ref(id) + `"`}.xml()).Resources(tbl, apkgen.TableOptions{})
		}, []string{dbg}},
		{"debuggable as string", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{app: `android:debuggable="TRUE"`}.xml())
		}, []string{dbg}},
		{"attributes without resource IDs are ignored, as Android does", func(t *testing.T) *apkgen.APK {
			b, err := apkgen.EncodeAXMLWith(m{app: `android:debuggable="true"`}.xml(), apkgen.AXMLOptions{NoResourceMap: true})
			if err != nil {
				t.Fatal(err)
			}
			// Without IDs, allowBackup and uses-sdk are also ignored: minSdk
			// and targetSdk fall back to 1.
			return apkgen.New().Add(apk.ManifestPath, b)
		}, []string{bakL, ctL, minL, userM}},

		// allowBackup
		{"allowBackup default", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{noBackupAttr: true}.xml())
		}, []string{bakL}},
		{"allowBackup true", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{noBackupAttr: true, app: `android:allowBackup="true"`}.xml())
		}, []string{bakM}},
		{"allowBackup true with extraction rules", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{noBackupAttr: true, app: `android:allowBackup="true" android:dataExtractionRules="@0x7F140000"`}.xml())
		}, []string{bakL}},

		// cleartext without NSC
		{"usesCleartextTraffic true", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{app: `android:usesCleartextTraffic="true"`}.xml())
		}, []string{ctM}},
		{"cleartext default before API 28", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{minSDK: "26", targetSDK: "27"}.xml())
		}, []string{ctL}},
		{"cleartext disabled explicitly before API 28", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{minSDK: "26", targetSDK: "27", app: `android:usesCleartextTraffic="false"`}.xml())
		}, nil},

		// SDK levels
		{"low minSdk", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{minSDK: "21", targetSDK: "34"}.xml())
		}, []string{minL}},
		{"no uses-sdk", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{minSDK: "-"}.xml())
		}, []string{ctL, minL, userM}},
		{"targetSdk defaults to minSdk", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{minSDK: "23", targetSDK: "none"}.xml())
		}, []string{ctL, minL, userM}},

		// exported components
		{"launcher activity", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{body: `<activity android:name=".Main" android:exported="true">` + launcher + `</activity>`}.xml())
		}, nil},
		{"exported activity", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{body: `<activity android:name=".Share" android:exported="true"/>`}.xml())
		}, []string{expL}},
		{"implicitly exported activity before API 31", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{targetSDK: "30", body: `<activity android:name=".Link">` + viewFilter + `</activity>`}.xml())
		}, []string{expL}},
		{"activity with intent filter but exported=false", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{body: `<activity android:name=".Link" android:exported="false">` + viewFilter + `</activity>`}.xml())
		}, nil},
		{"exported service and receiver", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{body: `<service android:name=".Sync" android:exported="true"/>
				<receiver android:name="com.other.Boot" android:exported="true"/>`}.xml())
		}, []string{expM, expM}},
		{"exported service with system permission", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{body: `<service android:name=".Job" android:exported="true" android:permission="android.permission.BIND_JOB_SERVICE"/>`}.xml())
		}, nil},
		{"exported service with own signature permission", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{
				top:  `<permission android:name="com.example.app.SYNC" android:protectionLevel="2"/>`,
				body: `<service android:name=".Sync" android:exported="true" android:permission="com.example.app.SYNC"/>`,
			}.xml())
		}, nil},
		{"exported service with own normal permission", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{
				top:  `<permission android:name="com.example.app.SYNC"/>`,
				body: `<service android:name=".Sync" android:exported="true" android:permission="com.example.app.SYNC"/>`,
			}.xml())
		}, []string{expM}},
		{"application-level permission protects components", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{app: `android:permission="com.other.PERM"`, body: `<service android:name=".Sync" android:exported="true"/>`}.xml())
		}, nil},
		{"exported provider without permissions", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{body: `<provider android:name=".Data" android:authorities="com.example.data" android:exported="true"/>`}.xml())
		}, []string{expM}},
		{"exported provider with read permission only", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{body: `<provider android:name=".Data" android:authorities="a" android:exported="true" android:readPermission="com.other.READ"/>`}.xml())
		}, []string{expM}},
		{"exported provider with read and write permissions", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{body: `<provider android:name=".Data" android:authorities="a" android:exported="true" android:readPermission="com.other.R" android:writePermission="com.other.W"/>`}.xml())
		}, nil},
		{"provider exported by default on old SDKs", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{minSDK: "16", targetSDK: "34", body: `<provider android:name=".Data" android:authorities="a"/>`}.xml())
		}, []string{expM, minL}},
		{"provider not exported by default", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{body: `<provider android:name=".Data" android:authorities="a"/>`}.xml())
		}, nil},

		// network security config
		{"NSC overrides usesCleartextTraffic", func(t *testing.T) *apkgen.APK {
			return withNSC(t, m{app: `android:usesCleartextTraffic="true"`}, `<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>`)
		}, nil},
		{"NSC base cleartext", func(t *testing.T) *apkgen.APK {
			return withNSC(t, m{}, `<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>`)
		}, []string{ctM}},
		{"NSC base cleartext default before API 28", func(t *testing.T) *apkgen.APK {
			return withNSC(t, m{targetSDK: "27"}, `<network-security-config><base-config/></network-security-config>`)
		}, []string{ctL}},
		{"NSC domain cleartext", func(t *testing.T) *apkgen.APK {
			return withNSC(t, m{}, `<network-security-config>
				<domain-config cleartextTrafficPermitted="true"><domain includeSubdomains="true">legacy.example.com</domain></domain-config>
			</network-security-config>`)
		}, []string{ctL}},
		{"NSC base trusts user CAs", func(t *testing.T) *apkgen.APK {
			return withNSC(t, m{}, `<network-security-config><base-config><trust-anchors>
				<certificates src="system"/><certificates src="user" overridePins="true"/>
			</trust-anchors></base-config></network-security-config>`)
		}, []string{userH}},
		{"NSC base trusts only system CAs before API 24", func(t *testing.T) *apkgen.APK {
			return withNSC(t, m{minSDK: "24", targetSDK: "23"}, `<network-security-config><base-config cleartextTrafficPermitted="false"><trust-anchors>
				<certificates src="system"/>
			</trust-anchors></base-config></network-security-config>`)
		}, nil},
		{"NSC without trust anchors before API 24 trusts user CAs", func(t *testing.T) *apkgen.APK {
			return withNSC(t, m{minSDK: "24", targetSDK: "23"}, `<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>`)
		}, []string{userM}},
		{"NSC nested domain trusts user CAs", func(t *testing.T) *apkgen.APK {
			return withNSC(t, m{}, `<network-security-config>
				<domain-config><domain>api.example.com</domain>
					<trust-anchors><certificates src="user"/></trust-anchors>
					<domain-config cleartextTrafficPermitted="true"><domain>old.example.com</domain></domain-config>
				</domain-config>
			</network-security-config>`)
		}, []string{ctL, userM, userM}},
		{"NSC debug-overrides in release build", func(t *testing.T) *apkgen.APK {
			return withNSC(t, m{}, `<network-security-config><debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides></network-security-config>`)
		}, nil},
		{"NSC debug-overrides in debuggable build", func(t *testing.T) *apkgen.APK {
			return withNSC(t, m{app: `android:debuggable="true"`}, `<network-security-config><debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides></network-security-config>`)
		}, []string{dbg, userM}},
		{"NSC unresolvable: network checks skipped", func(t *testing.T) *apkgen.APK {
			return apkgen.New().Manifest(t, m{app: `android:usesCleartextTraffic="true" android:networkSecurityConfig="@0x7F990000"`}.xml())
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := analyze(t, tt.apk(t))
			got := summary(res.Findings)
			want := slices.Clone(tt.want)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("findings = %v, want %v", got, want)
				for _, f := range res.Findings {
					t.Logf("  %s %s: %s [%s]", f.RuleID, f.Severity, f.Title, f.Location.Detail)
				}
				for _, w := range res.Warnings {
					t.Logf("  warning %s: %s", w.Path, w.Message)
				}
			}
			for _, f := range res.Findings {
				if f.Category != finding.CategoryManifest || f.Title == "" || f.Description == "" || f.Location.Path == "" || len(f.References) == 0 {
					t.Errorf("incomplete finding: %+v", f)
				}
			}
		})
	}
}

func TestFindingDetails(t *testing.T) {
	res := analyze(t, withNSC(t, m{
		targetSDK: "34", minSDK: "26",
		body: `<service android:name="Sync" android:exported="true"/>`,
	}, `<network-security-config><domain-config cleartextTrafficPermitted="true">
		<domain includeSubdomains="true">legacy.example.com</domain><domain>cdn.example.com</domain>
	</domain-config></network-security-config>`))

	var exp, ct *finding.Finding
	for i := range res.Findings {
		switch res.Findings[i].RuleID {
		case RuleExported:
			exp = &res.Findings[i]
		case RuleCleartext:
			ct = &res.Findings[i]
		}
	}
	if exp == nil || ct == nil {
		t.Fatalf("missing findings: %v", summary(res.Findings))
	}
	if !strings.HasPrefix(exp.Location.Detail, "service com.example.app.Sync (line ") {
		t.Errorf("exported detail = %q", exp.Location.Detail)
	}
	if exp.CWE[0] != "CWE-926" || !strings.Contains(exp.References[0], "service-element#exported") {
		t.Errorf("exported CWE/refs = %v %v", exp.CWE, exp.References)
	}
	if ct.Location.Path != nscPathTest || !strings.Contains(ct.Description, "legacy.example.com (and subdomains), cdn.example.com") {
		t.Errorf("cleartext finding = %+v", ct)
	}
}

func TestImplicitExportNoteOnAndroid12(t *testing.T) {
	res := analyze(t, apkgen.New().Manifest(t, m{targetSDK: "31",
		body: `<receiver android:name=".R"><intent-filter><action android:name="x.Y"/></intent-filter></receiver>`}.xml()))
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Description, "Android 12+ refuses to install") {
		t.Errorf("findings = %+v", res.Findings)
	}
}

func TestManifestDecoding(t *testing.T) {
	tbl := apkgen.NewTable("com.example.app")
	ver := tbl.Add("string", "version", apkgen.StrValue("2.5.1-beta"))
	res := analyze(t, apkgen.New().Manifest(t, `<manifest xmlns:android="http://schemas.android.com/apk/res/android"
	    package="com.example.app" android:versionCode="1234" android:versionName="`+ref(ver)+`">
	  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35"/>
	  <application android:allowBackup="false">
	    <activity android:name=".ui.Main" android:exported="true">
	      <intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter>
	    </activity>
	    <service android:name="Plain"/>
	    <receiver android:name="org.lib.Receiver"/>
	  </application>
	</manifest>`).Resources(tbl, apkgen.TableOptions{}))

	got := res.Manifest
	if got.Package != "com.example.app" || got.VersionCode != "1234" || got.VersionName != "2.5.1-beta" ||
		got.MinSDK != 24 || got.TargetSDK != 35 {
		t.Errorf("manifest = %+v", got)
	}
	var names []string
	for _, c := range got.Application.Components {
		names = append(names, c.Kind+":"+c.Name)
	}
	want := []string{"activity:com.example.app.ui.Main", "service:com.example.app.Plain", "receiver:org.lib.Receiver"}
	if !slices.Equal(names, want) {
		t.Errorf("components = %v, want %v", names, want)
	}
	if !got.Application.Components[0].IsLauncher() {
		t.Error("launcher not detected")
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warnings: %v", res.Warnings)
	}
}

func TestNSCResolution(t *testing.T) {
	const nsc = `<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>`
	tests := []struct {
		name        string
		apk         func(t *testing.T) *apkgen.APK
		wantPath    string
		wantNSC     bool
		wantWarning string
	}{
		{
			name: "obfuscated resource path",
			apk: func(t *testing.T) *apkgen.APK {
				tbl := apkgen.NewTable("com.example.app")
				id := tbl.Add("xml", "a", apkgen.StrValue("res/zZ.xml"))
				return apkgen.New().Manifest(t, m{app: `android:networkSecurityConfig="` + ref(id) + `"`}.xml()).
					Resources(tbl, apkgen.TableOptions{Sparse: true}).XML(t, "res/zZ.xml", nsc)
			},
			wantPath: "res/zZ.xml", wantNSC: true,
		},
		{
			name: "no resource table, conventional path",
			apk: func(t *testing.T) *apkgen.APK {
				return apkgen.New().Manifest(t, m{app: `android:networkSecurityConfig="@0x7F120000"`}.xml()).XML(t, nscPathTest, nsc)
			},
			wantPath: nscPathTest, wantNSC: true, wantWarning: "by convention",
		},
		{
			name: "unresolvable",
			apk: func(t *testing.T) *apkgen.APK {
				return apkgen.New().Manifest(t, m{app: `android:networkSecurityConfig="@0x7F120000"`}.xml())
			},
			wantWarning: "network security checks skipped",
		},
		{
			name: "referenced file missing",
			apk: func(t *testing.T) *apkgen.APK {
				tbl := apkgen.NewTable("com.example.app")
				id := tbl.Add("xml", "nsc", apkgen.StrValue("res/xml/gone.xml"))
				return apkgen.New().Manifest(t, m{app: `android:networkSecurityConfig="` + ref(id) + `"`}.xml()).Resources(tbl, apkgen.TableOptions{})
			},
			wantPath: "res/xml/gone.xml", wantWarning: "cannot read network security configuration",
		},
		{
			name: "wrong root element",
			apk: func(t *testing.T) *apkgen.APK {
				return withNSC(t, m{}, `<paths/>`)
			},
			wantPath: nscPathTest, wantWarning: "not <network-security-config>",
		},
		{
			name: "broken resource table",
			apk: func(t *testing.T) *apkgen.APK {
				return apkgen.New().Manifest(t, m{app: `android:networkSecurityConfig="@0x7F120000"`}.xml()).
					AddStored(ResourcesPath, []byte("garbage!!garbage!!")).XML(t, nscPathTest, nsc)
			},
			wantPath: nscPathTest, wantNSC: true, wantWarning: "cannot parse resource table",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := analyze(t, tt.apk(t))
			if res.NSCPath != tt.wantPath || (res.NSC != nil) != tt.wantNSC {
				t.Errorf("NSCPath = %q, NSC parsed = %v; want %q, %v", res.NSCPath, res.NSC != nil, tt.wantPath, tt.wantNSC)
			}
			var msgs []string
			for _, w := range res.Warnings {
				msgs = append(msgs, w.Message)
			}
			if tt.wantWarning != "" && !strings.Contains(strings.Join(msgs, "\n"), tt.wantWarning) {
				t.Errorf("warnings %q do not mention %q", msgs, tt.wantWarning)
			}
			if tt.wantWarning == "" && len(msgs) != 0 {
				t.Errorf("unexpected warnings: %q", msgs)
			}
		})
	}
}

func TestAnalyzeErrors(t *testing.T) {
	tests := []struct {
		name    string
		apk     func(t *testing.T) *apkgen.APK
		wantErr error
		wantMsg string
	}{
		{"no manifest", func(*testing.T) *apkgen.APK { return apkgen.New().Add("classes.dex", nil) }, fs.ErrNotExist, ""},
		{"garbage manifest", func(*testing.T) *apkgen.APK { return apkgen.New().Add(apk.ManifestPath, []byte("<manifest/>")) }, nil, "parse"},
		{"wrong root", func(t *testing.T) *apkgen.APK { return apkgen.New().Manifest(t, `<application/>`) }, nil, "not <manifest>"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkg, err := apk.Open(tt.apk(t).WriteFile(t), apk.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			defer pkg.Close()
			_, err = Analyze(pkg)
			if err == nil {
				t.Fatal("Analyze succeeded, want error")
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("err = %v, want %v", err, tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantMsg) {
				t.Errorf("err = %v, want substring %q", err, tt.wantMsg)
			}
		})
	}
}

func TestClassName(t *testing.T) {
	tests := []struct{ name, want string }{
		{".Main", "com.example.app.Main"},
		{".ui.Main", "com.example.app.ui.Main"},
		{"Main", "com.example.app.Main"},
		{"org.lib.Thing", "org.lib.Thing"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := className("com.example.app", tt.name); got != tt.want {
			t.Errorf("className(%q) = %q, want %q", tt.name, got, tt.want)
		}
	}
}
