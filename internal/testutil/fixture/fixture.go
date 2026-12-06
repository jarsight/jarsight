// Package fixture builds a synthetic APK that triggers every analyzer, for
// end-to-end tests of the scan pipeline and the command line.
package fixture

import (
	"encoding/json"
	"testing"

	"github.com/jarsight/jarsight/data"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

// HostileClass is a class name carrying a terminal escape sequence (clear
// screen) inside a tracker package, to test output sanitization.
const HostileClass = "com.appsflyer.\x1b[2JEvil"

// Secret returns the first (fake) example of a secrets.json rule. Tests
// take secrets from there so that none is written literally in Go code.
func Secret(tb testing.TB, ruleID string) string {
	tb.Helper()
	var f struct {
		Rules []struct {
			ID       string   `json:"id"`
			Examples []string `json:"examples"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(data.Secrets, &f); err != nil {
		tb.Fatal(err)
	}
	for _, r := range f.Rules {
		if r.ID == ruleID {
			return r.Examples[0]
		}
	}
	tb.Fatalf("no secrets rule %q", ruleID)
	return ""
}

// App writes the APK to a temporary file and returns its path. It
// contains:
//   - manifest: debuggable application, exported service without permission;
//   - inventory: OkHttp 4.12.0 (DEX string), OpenSSL 1.1.1w (native library);
//   - secrets: an AWS access key ID in the DEX;
//   - trackers: AppsFlyer classes, one of them with a hostile name.
func App(tb testing.TB) string {
	tb.Helper()
	return apkgen.New().
		Manifest(tb, `<manifest xmlns:android="http://schemas.android.com/apk/res/android"
		    package="com.example.demo" android:versionCode="7" android:versionName="1.4.2">
		  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>
		  <application android:debuggable="true" android:allowBackup="false">
		    <service android:name=".SyncService" android:exported="true"/>
		  </application>
		</manifest>`).
		Classes("classes.dex", "com.example.demo.MainActivity", "com.appsflyer.AppsFlyerLib", HostileClass).
		DEX("classes2.dex", "okhttp/4.12.0", Secret(tb, "aws-access-key-id")).
		AddStored("lib/arm64-v8a/libcrypto.so", apkgen.ELF{Imports: []string{"memcpy", "__stack_chk_fail"}, Data: "\x00OpenSSL 1.1.1w  11 Sep 2023\x00"}.Bytes()).
		WriteFile(tb)
}
