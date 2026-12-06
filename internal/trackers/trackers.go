// Package trackers detects third-party tracking SDKs from the classes
// defined in a package's DEX files, using the code signatures of the
// Exodus Privacy tracker database (ODbL 1.0), and reports what tweasel's
// TrackHAR (CC0) has observed each tracker transmit.
package trackers

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/jarsight/jarsight/data"
	"github.com/jarsight/jarsight/internal/android/dex"
	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
)

type embedded struct {
	db *Database
	m  *matcher
}

var defaultDB = sync.OnceValue(func() embedded {
	db, err := loadDatabase(data.ExodusTrackers, data.TweaselTrackers)
	if err != nil {
		panic("trackers: embedded tracker data is invalid: " + err.Error())
	}
	return embedded{db: db, m: newMatcher(db.Trackers)}
})

// Attribution is the credit line that reports using tracker results must
// include, as the Exodus Privacy database license requires.
func Attribution() string { return defaultDB().db.Attribution }

// Detection is a tracker found in the package.
type Detection struct {
	Tracker *Tracker
	// Path is the first DEX file (in loading order) with a matching class.
	Path string
	// Example is the first matching class name (in sorted order) in Path.
	Example string
	// Signature is the Exodus signature that matched Example.
	Signature string
	// Classes counts the matching classes in all DEX files.
	Classes int
}

// Result holds the trackers found in a package.
type Result struct {
	Detections []Detection
	Findings   []finding.Finding
	Warnings   []finding.Warning
}

// Scan detects trackers in the classes of the package's DEX files.
func Scan(pkg *apk.Package) *Result {
	e := defaultDB()
	return scan(pkg, e.m)
}

func scan(pkg *apk.Package, m *matcher) *Result {
	res := &Result{}
	type hit struct {
		Detection
		// lastClass and lastPath avoid counting a class twice when two
		// signatures of the tracker match it.
		lastClass, lastPath string
	}
	found := map[*Tracker]*hit{}
	var order []*Tracker
	for _, f := range pkg.DEXFiles() {
		b, err := f.Read()
		if err != nil {
			res.Warnings = append(res.Warnings, finding.Warning{Path: f.Name, Message: fmt.Sprintf("cannot read: %v", err)})
			continue
		}
		damaged, err := dex.Classes(b, func(desc []byte) bool {
			class, ok := className(pkg.Deobfuscate(desc))
			if !ok {
				return true
			}
			m.match(class, func(s signature) {
				d := found[s.tracker]
				switch {
				case d == nil:
					d = &hit{Detection: Detection{Tracker: s.tracker, Path: f.Name, Example: class, Signature: s.raw}}
					found[s.tracker] = d
					order = append(order, s.tracker)
				case d.lastClass == class && d.lastPath == f.Name:
					return
				case d.Path == f.Name && class < d.Example:
					d.Example, d.Signature = class, s.raw
				}
				d.lastClass, d.lastPath = class, f.Name
				d.Classes++
			})
			return true
		})
		if err != nil {
			res.Warnings = append(res.Warnings, finding.Warning{Path: f.Name, Message: fmt.Sprintf("cannot read DEX class list: %v", err)})
		} else if damaged > 0 {
			res.Warnings = append(res.Warnings, finding.Warning{Path: f.Name, Message: fmt.Sprintf("%d class definitions with invalid indexes skipped", damaged)})
		}
	}
	slices.SortFunc(order, func(a, b *Tracker) int { return a.ID - b.ID })
	for _, t := range order {
		d := found[t]
		res.Detections = append(res.Detections, d.Detection)
		res.Findings = append(res.Findings, toFinding(&d.Detection))
	}
	return res
}

// className converts a class descriptor ("Lcom/example/Foo;") to its Java
// name ("com.example.Foo"). Arrays and primitives are not classes.
func className(desc []byte) (string, bool) {
	if len(desc) < 3 || desc[0] != 'L' || desc[len(desc)-1] != ';' {
		return "", false
	}
	name := dex.DecodeMUTF8(desc[1 : len(desc)-1])
	return strings.ReplaceAll(name, "/", "."), true
}

func toFinding(d *Detection) finding.Finding {
	t := d.Tracker
	var desc strings.Builder
	fmt.Fprintf(&desc, "The package contains the %s tracker SDK", t.Name)
	if len(t.Categories) > 0 {
		fmt.Fprintf(&desc, " (%s)", strings.Join(t.Categories, ", "))
	}
	desc.WriteString(". Its presence does not prove that it runs or what it sends, but it should be declared in the app's privacy policy and data safety section.")
	if len(t.DataTypes) > 0 {
		fmt.Fprintf(&desc, " tweasel has observed this tracker transmit: %s.", strings.Join(t.DataTypes, ", "))
	}
	desc.WriteString(" Signature from the Exodus Privacy tracker database (ODbL).")

	var evidence string
	if d.Classes > 1 {
		evidence = fmt.Sprintf("%s and %d more classes matching %q", d.Example, d.Classes-1, d.Signature)
	} else {
		evidence = fmt.Sprintf("%s matching %q", d.Example, d.Signature)
	}
	refs := []string{fmt.Sprintf("https://reports.exodus-privacy.eu.org/en/trackers/%d/", t.ID)}
	if t.Website != "" {
		refs = append(refs, t.Website)
	}
	return finding.Finding{
		RuleID:      fmt.Sprintf("JRS-TRACKER-%d", t.ID),
		Category:    finding.CategoryTracker,
		Severity:    finding.SeverityLow,
		Title:       "Tracker: " + t.Name,
		Description: desc.String(),
		Location:    finding.Location{Path: d.Path, Detail: "class " + d.Example},
		Evidence:    evidence,
		References:  refs,
	}
}
