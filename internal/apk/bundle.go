package apk

import (
	"cmp"
	"slices"
	"strings"
)

// Android App Bundle (AAB) layout. A bundle is what developers upload to
// Google Play, which builds the APKs users install from it. Each module
// (base, dynamic features, asset packs) is a directory holding the same
// files as an APK in other places, with the XML files and the resource
// table compiled to protobuf:
//
//	BundleConfig.pb
//	BUNDLE-METADATA/...                   build metadata (R8 mapping, dependencies)
//	META-INF/                             jarsigner signature (upload key)
//	base/manifest/AndroidManifest.xml     -> AndroidManifest.xml
//	base/dex/classes*.dex                 -> classes*.dex
//	base/lib/<abi>/*.so                   -> lib/<abi>/*.so
//	base/assets/, base/res/               -> assets/, res/
//	base/resources.pb                     -> resources.arsc
//	base/root/...                         -> ... (META-INF/*.version, *.properties)
const (
	// BundleConfigPath marks an app bundle.
	BundleConfigPath = "BundleConfig.pb"
	// BundleMappingPath holds the R8/ProGuard mapping of the bundle's code,
	// stored there by the Android Gradle plugin for Google Play.
	BundleMappingPath = "BUNDLE-METADATA/com.android.tools.build.obfuscation/proguard.map"
	// BundleDependenciesPath lists the libraries the build declared, as
	// the Android Gradle plugin reports them to Google Play.
	BundleDependenciesPath = "BUNDLE-METADATA/com.android.tools.build.libraries/dependencies.pb"

	moduleManifest = "/manifest/AndroidManifest.xml"
	// maxModules caps the modules read from one bundle.
	maxModules = 128
)

// IsBundle reports whether the package is an Android App Bundle.
func (p *Package) IsBundle() bool {
	_, ok := p.byName[BundleConfigPath]
	return ok && len(p.BundleModules()) > 0
}

// BundleModules returns the names of the bundle's modules, "base" first,
// then in name order. At most maxModules are returned.
func (p *Package) BundleModules() []string {
	var mods []string
	for _, e := range p.entries {
		name, ok := strings.CutSuffix(e.Name, moduleManifest)
		if ok && name != "" && !strings.Contains(name, "/") && unsafeName(name) == "" {
			mods = append(mods, name)
		}
	}
	slices.SortFunc(mods, func(a, b string) int {
		return cmp.Or(cmp.Compare(boolInt(a != "base"), boolInt(b != "base")), cmp.Compare(a, b))
	})
	return mods[:min(len(mods), maxModules)]
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// moduleName returns the name an entry of module m takes in the APK
// layout, or "" if the entry is not part of the module's APK content.
// Bundle metadata files (assets.pb, native.pb...) are left out.
func moduleName(m, name string) string {
	rest, ok := strings.CutPrefix(name, m+"/")
	if !ok || rest == "" || strings.HasSuffix(rest, "/") {
		return ""
	}
	switch {
	case rest == "manifest/AndroidManifest.xml":
		return ManifestPath
	case rest == "resources.pb":
		return "resources.arsc"
	case strings.HasPrefix(rest, "dex/"):
		return strings.TrimPrefix(rest, "dex/")
	case strings.HasPrefix(rest, "lib/"), strings.HasPrefix(rest, "assets/"), strings.HasPrefix(rest, "res/"):
		return rest
	case strings.HasPrefix(rest, "root/"):
		return strings.TrimPrefix(rest, "root/")
	}
	return ""
}

// Module returns a view of bundle module m laid out like an APK, so that
// the analyzers read it as they read an APK. The view shares the bundle's
// file, limits and read budget; it must not outlive the bundle and does
// not need to be closed. Entry names in the view can be mapped back to
// the bundle with EntryPath.
func (p *Package) Module(m string) *Package {
	v := &Package{
		Path:   p.Path,
		SHA256: p.SHA256,
		Size:   p.Size,
		limits: p.limits,
		file:   p.file,
		byName: map[string]*Entry{},
		read:   p.read,
		Proto:  true,
		origin: map[string]string{},
	}
	// Files under root/ go last: they must not replace the module's own
	// manifest, code or resources.
	var root []*Entry
	add := func(e *Entry, name string) {
		if _, dup := v.byName[name]; dup {
			v.warn(e.Name, "conflicts with "+v.origin[name]+" in the APK layout; ignored")
			return
		}
		ne := *e
		ne.Name, ne.pkg = name, v
		v.byName[name] = &ne
		v.origin[name] = e.Name
		v.entries = append(v.entries, &ne)
	}
	for _, e := range p.entries {
		name := moduleName(m, e.Name)
		switch {
		case name == "":
		case strings.HasPrefix(e.Name, m+"/root/"):
			root = append(root, e)
		default:
			add(e, name)
		}
	}
	for _, e := range root {
		add(e, moduleName(m, e.Name))
	}
	return v
}

// EntryPath returns the name of an entry in the file it comes from: for a
// bundle module view, the name inside the bundle (dex/classes.dex becomes
// base/dex/classes.dex); otherwise name itself.
func (p *Package) EntryPath(name string) string {
	if o, ok := p.origin[name]; ok {
		return o
	}
	return name
}

// IsModule reports whether the package is a view of an app bundle module.
func (p *Package) IsModule() bool {
	return p.origin != nil
}

// ClassMapper maps the type descriptor of an obfuscated class
// ("La/b/c;") to the original one ("Lcom/example/Foo;").
type ClassMapper interface {
	Original(desc []byte) ([]byte, bool)
}

// SetClassMapper makes Deobfuscate use m, e.g. an R8 mapping file.
func (p *Package) SetClassMapper(m ClassMapper) {
	p.classes = m
}

// Deobfuscate returns the original type descriptor of a class defined in
// the package's code, or desc itself if there is no mapping for it.
func (p *Package) Deobfuscate(desc []byte) []byte {
	if p.classes == nil {
		return desc
	}
	if orig, ok := p.classes.Original(desc); ok {
		return orig
	}
	return desc
}
