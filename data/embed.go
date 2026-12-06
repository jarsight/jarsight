// Package data embeds the rule files shipped inside the jarsight binary.
//
// The files are plain JSON so that contributors can add rules without
// touching Go code. Every rule must be verified against a real artifact
// and carry examples that the test suite checks.
package data

import _ "embed"

// Libraries holds libraries.json: version-string rules for DEX files and
// native libraries.
//
//go:embed libraries.json
var Libraries []byte

// Secrets holds secrets.json: patterns of credentials and sensitive URLs.
//
//go:embed secrets.json
var Secrets []byte

// SecretsGitleaks holds secrets-gitleaks.json (MIT): secret patterns
// imported from gitleaks by tools/update-secrets. See LICENSE-gitleaks.md.
//
//go:embed secrets-gitleaks.json
var SecretsGitleaks []byte

// ExodusTrackers holds exodus-trackers.json: tracker code signatures from
// the Exodus Privacy database. Unlike the rest of the repository, this file
// is licensed under the ODbL 1.0; see LICENSE-exodus-trackers.md.
//
//go:embed exodus-trackers.json
var ExodusTrackers []byte

// TweaselTrackers holds tweasel-trackers.json (CC0): the kinds of data that
// tweasel's TrackHAR has observed each tracker transmit.
//
//go:embed tweasel-trackers.json
var TweaselTrackers []byte

// RetireJSLibs holds retire-jslibs.json (Apache-2.0): patterns that
// recognize JavaScript libraries and their versions, and their known
// vulnerabilities, from Retire.js. See LICENSE-retirejs.md.
//
//go:embed retire-jslibs.json
var RetireJSLibs []byte

// LibraryPackages holds library-packages.json: libraries recognized by the
// Java packages of their classes, for those that leave no version string.
//
//go:embed library-packages.json
var LibraryPackages []byte
