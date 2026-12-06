package scan

import (
	"errors"
	"fmt"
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
	// containers are bundle files whose APKs were read into memory; they
	// are kept to report their archive warnings.
	containers []*apk.Package
	// file is the single file given, if only one was: an APK or a bundle.
	file *apk.Package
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
		inner, err := openBundle(pkg, limits)
		if err != nil {
			_ = pkg.Close()
			return fail(fmt.Errorf("%s: %w", p, err))
		}
		a.containers = append(a.containers, pkg)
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

// openBundle reads the APKs of a bundle into memory. bundletool's .apks
// files also hold standalone APKs for old devices: when split APKs are
// present, only they are taken.
func openBundle(pkg *apk.Package, limits apk.Limits) ([]*input, error) {
	isAPK := func(name string) bool {
		return strings.HasSuffix(strings.ToLower(name), ".apk") && !strings.HasSuffix(name, "/")
	}
	entries := pkg.Match(isAPK)
	if len(entries) == 0 {
		return nil, errors.New("not an APK (no AndroidManifest.xml) nor a bundle of APKs")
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
	for _, e := range entries {
		data, err := e.Read()
		if err == nil {
			var inner *apk.Package
			inner, err = apk.OpenBytes(path.Clean(e.Name), data, limits)
			if err == nil {
				out = append(out, &input{pkg: inner, name: path.Clean(e.Name)})
				continue
			}
		}
		for _, in := range out {
			_ = in.pkg.Close()
		}
		return nil, fmt.Errorf("%s: %w", e.Name, err)
	}
	return out, nil
}
