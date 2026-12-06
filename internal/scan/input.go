package scan

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/manifest"
)

// maxBundleAPKs caps the APKs read from one bundle file.
const maxBundleAPKs = 128

// input is one APK of the app: the base APK or a split.
type input struct {
	pkg *apk.Package
	// name identifies the APK in reports when the app has several: the
	// file name, or the entry name inside a bundle.
	name     string
	manifest *manifest.Manifest // nil if unreadable
	split    bool
}

// app is the set of APKs scanned together.
type app struct {
	base   *input
	splits []*input
	// containers are bundle files whose APKs were extracted; they are kept
	// to report their archive warnings.
	containers []*apk.Package
	// tempDirs hold the APKs extracted from bundles; removed by close.
	tempDirs []string
	// file is the single file given, if only one was: an APK or a bundle.
	file *apk.Package
	// bundle is the Android App Bundle (.aab), if one was given; its
	// modules are the inputs.
	bundle *apk.Package
}

func (a *app) inputs() []*input {
	return append([]*input{a.base}, a.splits...)
}

func (a *app) close() {
	for _, in := range a.inputs() {
		if in != nil {
			_ = in.pkg.Close()
		}
	}
	for _, c := range a.containers {
		_ = c.Close()
	}
	for _, d := range a.tempDirs {
		_ = os.RemoveAll(d)
	}
}

// load opens the given files: one APK, a base APK and its splits, or a
// bundle (.apks, .xapk, .apkm...) holding them, and tells the base APK
// from the splits.
func load(paths []string, limits apk.Limits) (*app, error) {
	if len(paths) == 0 {
		return nil, errors.New("no APK given")
	}
	a := &app{}
	var all []*input
	fail := func(err error) (*app, error) {
		for _, in := range all {
			_ = in.pkg.Close()
		}
		for _, c := range a.containers {
			_ = c.Close()
		}
		for _, d := range a.tempDirs {
			_ = os.RemoveAll(d)
		}
		return nil, err
	}
	for _, p := range paths {
		pkg, err := apk.Open(p, limits)
		if err != nil {
			return fail(fmt.Errorf("%s: %w", p, err))
		}
		if len(paths) == 1 {
			a.file = pkg
		}
		if _, ok := pkg.Lookup(apk.ManifestPath); ok {
			all = append(all, &input{pkg: pkg, name: filepath.Base(p)})
			continue
		}
		a.containers = append(a.containers, pkg)
		if pkg.IsBundle() {
			if len(paths) > 1 {
				return fail(fmt.Errorf("%s: an app bundle (.aab) holds the whole app; scan it on its own", p))
			}
			a.bundle = pkg
			for _, m := range pkg.BundleModules() {
				all = append(all, &input{pkg: pkg.Module(m), name: m})
			}
			continue
		}
		dir, err := os.MkdirTemp("", "jarsight-bundle-")
		if err != nil {
			return fail(fmt.Errorf("%s: %w", p, err))
		}
		a.tempDirs = append(a.tempDirs, dir)
		inner, err := openBundle(pkg, dir, limits)
		if err != nil {
			return fail(fmt.Errorf("%s: %w", p, err))
		}
		all = append(all, inner...)
	}

	var bases []*input
	for _, in := range all {
		m, err := manifest.Read(in.pkg)
		if err == nil {
			in.manifest = m
			in.split = m.Split != ""
		}
		if !in.split {
			bases = append(bases, in)
		}
	}
	switch {
	case len(all) == 1:
		a.base = all[0]
		return a, nil
	case len(bases) == 0:
		return fail(errors.New("no base APK among the files: only splits"))
	case len(bases) > 1:
		return fail(fmt.Errorf("several base APKs (%s, %s): scan one app at a time", bases[0].name, bases[1].name))
	}
	a.base = bases[0]
	for _, in := range all {
		if in == a.base {
			continue
		}
		if a.base.manifest != nil && in.manifest.Package != a.base.manifest.Package {
			return fail(fmt.Errorf("split %s belongs to %s, not to %s", in.name, in.manifest.Package, a.base.manifest.Package))
		}
		a.splits = append(a.splits, in)
	}
	return a, nil
}

// openBundle extracts the APKs of a bundle into dir and opens them. They
// are written to disk rather than held in memory: a small, highly
// compressed bundle could otherwise exhaust the memory. bundletool's .apks
// files also hold standalone APKs for old devices: when split APKs are
// present, only they are taken.
func openBundle(pkg *apk.Package, dir string, limits apk.Limits) ([]*input, error) {
	isAPK := func(name string) bool {
		return strings.HasSuffix(strings.ToLower(name), ".apk") && !strings.HasSuffix(name, "/")
	}
	entries := pkg.Match(isAPK)
	if len(entries) == 0 {
		return nil, errors.New("not an APK (no AndroidManifest.xml), an app bundle (.aab) nor a set of APKs (.apks, .xapk, .apkm)")
	}
	var splits []*apk.Entry
	for _, e := range entries {
		if strings.HasPrefix(e.Name, "splits/") {
			splits = append(splits, e)
		}
	}
	if len(splits) > 0 {
		entries = splits
	}
	if len(entries) > maxBundleAPKs {
		return nil, fmt.Errorf("bundle holds %d APKs (limit %d)", len(entries), maxBundleAPKs)
	}
	var out []*input
	for i, e := range entries {
		inner, err := extract(e, filepath.Join(dir, fmt.Sprintf("%d.apk", i)), limits)
		if err != nil {
			for _, in := range out {
				_ = in.pkg.Close()
			}
			return nil, fmt.Errorf("%s: %w", e.Name, err)
		}
		name := path.Clean(e.Name)
		inner.Path = name
		out = append(out, &input{pkg: inner, name: name})
	}
	return out, nil
}

// extract writes the entry to a new file at dst (never derived from the
// entry name) and opens it.
func extract(e *apk.Entry, dst string, limits apk.Limits) (*apk.Package, error) {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- path built from our temp dir and an index
	if err != nil {
		return nil, err
	}
	_, err = e.CopyTo(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	return apk.Open(dst, limits)
}
