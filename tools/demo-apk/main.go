// Command demo-apk writes a small synthetic APK with known problems, to try
// Jarsight, demonstrate it or test integrations such as the GitHub Action,
// without using a real app:
//
//	go run ./tools/demo-apk -o demo.apk
//	jarsight scan demo.apk
//
// It contains a debuggable manifest with an exported service, OkHttp 3.12.0
// (with known vulnerabilities), OpenSSL 1.1.1w built without stack canaries
// and AppsFlyer tracker classes. It contains no secrets, so that it can be
// committed or uploaded without tripping secret scanners.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

const manifest = `<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.demo" android:versionCode="7" android:versionName="1.4.2">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>
  <application android:debuggable="true" android:allowBackup="false">
    <service android:name=".SyncService" android:exported="true"/>
  </application>
</manifest>`

func main() {
	out := flag.String("o", "demo.apk", "output file")
	flag.Parse()
	if err := run(*out); err != nil {
		fmt.Fprintln(os.Stderr, "demo-apk:", err)
		os.Exit(1)
	}
}

func run(out string) error {
	b, err := build()
	if err != nil {
		return err
	}
	return os.WriteFile(out, b, 0o600)
}

func build() ([]byte, error) {
	axml, err := apkgen.EncodeAXML(manifest)
	if err != nil {
		return nil, err
	}
	return apkgen.New().
		Add(apkgen.ManifestPath, axml).
		Classes("classes.dex", "com.example.demo.MainActivity", "com.appsflyer.AppsFlyerLib").
		DEX("classes2.dex", "okhttp/3.12.0").
		AddStored("lib/arm64-v8a/libcrypto.so", apkgen.ELF{Imports: []string{"memcpy"}, Data: "\x00OpenSSL 1.1.1w  11 Sep 2023\x00"}.Bytes()).
		Build()
}
