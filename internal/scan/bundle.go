package scan

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/inventory"
	"github.com/jarsight/jarsight/internal/mapping"
	"github.com/jarsight/jarsight/internal/signing"
)

// useMapping loads the R8/ProGuard mapping, from the file given with
// --mapping or else from the app bundle's metadata, checks that it
// belongs to this build, and makes every APK or module use it. A mapping
// file given explicitly that belongs to another build is an error: its
// names would be wrong. Warnings explain what could not be checked.
func useMapping(a *app, path string) (*finding.Mapping, []finding.Warning, error) {
	var (
		m    *mapping.Map
		info *finding.Mapping
		ws   []finding.Warning
	)
	switch {
	case path != "":
		var err error
		m, err = mapping.Load(path)
		if err != nil {
			return nil, nil, fmt.Errorf("mapping file %s: %w", path, err)
		}
		info = &finding.Mapping{Source: finding.MappingFile, Path: path}
	case a.bundle != nil:
		e, ok := a.bundle.Lookup(apk.BundleMappingPath)
		if !ok {
			return nil, nil, nil
		}
		data, err := e.Read()
		if err == nil {
			m, err = mapping.Parse(bytes.NewReader(data))
		}
		if err != nil {
			return nil, []finding.Warning{{Path: apk.BundleMappingPath, Message: fmt.Sprintf("cannot read the bundle's R8 mapping: %v; obfuscated classes keep their renamed names", err)}}, nil
		}
		info = &finding.Mapping{Source: finding.MappingBundle, Path: apk.BundleMappingPath}
	default:
		return nil, nil, nil
	}
	info.ID, info.Renamed = m.ID, m.Renamed()

	appID, err := dexMapID(a.base)
	switch {
	case err != nil:
		ws = append(ws, finding.Warning{Message: fmt.Sprintf("cannot check that the mapping belongs to this build: %v", err)})
	case m.ID != "" && appID != "" && m.ID != appID:
		msg := fmt.Sprintf("the mapping is for another build (R8 map ID %s; this app was built with %s)", m.ID, appID)
		if info.Source == finding.MappingFile {
			return nil, nil, fmt.Errorf("mapping file %s: %s; use the mapping.txt of this exact build", path, msg)
		}
		return nil, []finding.Warning{{Path: apk.BundleMappingPath, Message: msg + "; it was not used"}}, nil
	case m.ID != "" && appID != "":
		info.Verified = true
	case appID == "":
		ws = append(ws, finding.Warning{Path: info.Path, Message: "cannot check that the mapping belongs to this build: the app's code has no R8 map ID (ProGuard, an old R8, or no obfuscation); renamed classes may be matched under wrong names if it does not"})
	default:
		ws = append(ws, finding.Warning{Path: info.Path, Message: "cannot check that the mapping belongs to this build: the mapping has no R8 map ID (ProGuard or an old R8); renamed classes may be matched under wrong names if it does not"})
	}
	for _, in := range a.inputs() {
		in.pkg.SetClassMapper(m)
	}
	return info, ws, nil
}

// dexMapID returns the R8 map ID recorded in the base APK's first DEX
// file, "" if none.
func dexMapID(base *input) (string, error) {
	dex := base.pkg.DEXFiles()
	if len(dex) == 0 {
		return "", nil
	}
	data, err := dex[0].Read()
	if err != nil {
		return "", err
	}
	return mapping.DEXMapID(data), nil
}

// bundleExtras reads what only an app bundle has: the dependency list
// for Google Play and the upload key's signature.
func bundleExtras(b *apk.Package, res *finding.Result) {
	data, err := b.ReadFile(apk.BundleDependenciesPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		res.Warnings = append(res.Warnings, finding.Warning{Path: apk.BundleDependenciesPath, Message: fmt.Sprintf("cannot read the dependency list: %v", err)})
	default:
		comps, err := inventory.BundleDependencies(data, apk.BundleDependenciesPath)
		if err != nil {
			res.Warnings = append(res.Warnings, finding.Warning{Path: apk.BundleDependenciesPath, Message: fmt.Sprintf("dependency list partly read: %v", err)})
		}
		res.Components = append(res.Components, comps...)
	}
	// The bundle is signed with the upload key. The APKs users install
	// are signed by Google Play with the app signing key, so the APK
	// signature checks do not apply; the signer is still reported.
	res.Target.Signing = signing.Analyze(b).Signing
}
