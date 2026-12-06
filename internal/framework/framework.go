// Package framework recognizes the cross-platform frameworks and engines in
// an Android app, and checks the configuration of Cordova apps.
//
// A framework found may be what the app is built with, or come with an
// embedded SDK: the Jitsi Meet SDK brings React Native into native apps.
package framework

import (
	"path"
	"strings"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
)

// Framework names, as shown in reports.
const (
	Flutter      = "Flutter"
	ReactNative  = "React Native"
	Capacitor    = "Capacitor"
	Cordova      = "Cordova"
	DotNet       = ".NET (Xamarin / MAUI)"
	Unity        = "Unity"
	NativeScript = "NativeScript"
	Qt           = "Qt"
	Godot        = "Godot"
)

// signature recognizes a framework by the files its build tools put in
// every APK. Only files that the framework itself ships are used, never
// names an app could plausibly choose for unrelated files.
type signature struct {
	name string
	// files are exact entry names.
	files []string
	// prefixes are entry name prefixes (directories).
	prefixes []string
	// libs are names of native libraries under lib/<abi>/.
	libs []string
	// libPrefixes are prefixes of native library names.
	libPrefixes []string
}

// signatures are tried in this order, which is also the report order.
var signatures = []signature{
	{name: Flutter, libs: []string{"libflutter.so"}, prefixes: []string{"assets/flutter_assets/"}},
	{name: ReactNative, libs: []string{"libreactnativejni.so", "libreactnative.so"}, files: []string{"assets/index.android.bundle"}},
	{name: Capacitor, files: []string{"assets/capacitor.config.json", "assets/capacitor.plugins.json"}},
	{name: Cordova, files: []string{"assets/www/cordova.js", "assets/www/cordova_plugins.js"}},
	{name: DotNet, libs: []string{"libmonodroid.so", "libmonosgen-2.0.so"}, prefixes: []string{"assemblies/"}},
	{name: Unity, libs: []string{"libunity.so"}, prefixes: []string{"assets/bin/Data/"}},
	{name: NativeScript, libs: []string{"libNativeScript.so"}},
	{name: Qt, libPrefixes: []string{"libQt5Core", "libQt6Core"}},
	{name: Godot, libs: []string{"libgodot_android.so"}},
}

func (s *signature) match(name string) bool {
	for _, f := range s.files {
		if name == f {
			return true
		}
	}
	for _, p := range s.prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	if len(s.libs) == 0 && len(s.libPrefixes) == 0 {
		return false
	}
	dir, base := path.Split(name)
	if parts := strings.Split(dir, "/"); len(parts) != 3 || parts[0] != "lib" || parts[1] == "" {
		return false
	}
	for _, l := range s.libs {
		if base == l {
			return true
		}
	}
	for _, p := range s.libPrefixes {
		if strings.HasPrefix(base, p) && strings.HasSuffix(base, ".so") {
			return true
		}
	}
	return false
}

// Detect returns the frameworks found in pkg, each with the first entry
// that identifies it.
func Detect(pkg *apk.Package) []finding.Framework {
	evidence := make([]string, len(signatures))
	for _, e := range pkg.Entries() {
		if e.IsDir() {
			continue
		}
		for i := range signatures {
			if evidence[i] == "" && signatures[i].match(e.Name) {
				evidence[i] = e.Name
			}
		}
	}
	var out []finding.Framework
	for i, ev := range evidence {
		if ev != "" {
			out = append(out, finding.Framework{Name: signatures[i].name, Evidence: ev})
		}
	}
	return out
}
