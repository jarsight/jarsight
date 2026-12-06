// Package resfile parses the compiled XML files and resource table of a
// package in the format it uses: binary (APK) or protobuf (app bundle
// modules).
package resfile

import (
	"github.com/jarsight/jarsight/internal/android/arsc"
	"github.com/jarsight/jarsight/internal/android/axml"
	"github.com/jarsight/jarsight/internal/apk"
)

// XML parses a compiled XML file of pkg, e.g. AndroidManifest.xml.
func XML(pkg *apk.Package, data []byte) (*axml.Document, error) {
	if pkg.Proto {
		return axml.ParseProto(data)
	}
	return axml.Parse(data)
}

// Table parses the resource table of pkg (resources.arsc).
func Table(pkg *apk.Package, data []byte) (*arsc.Table, error) {
	if pkg.Proto {
		return arsc.ParseProto(data)
	}
	return arsc.Parse(data)
}
