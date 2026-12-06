package main

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/scan"
)

// The demo must keep showing each kind of finding the docs promise, and
// no secret.
func TestDemoAPK(t *testing.T) {
	path := filepath.Join(t.TempDir(), "demo.apk")
	if err := run(path); err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(context.Background(), []string{path}, scan.Options{Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	var comps []string
	for _, c := range res.Components {
		comps = append(comps, c.Name+" "+c.Version)
	}
	for _, want := range []string{"okhttp 3.12.0", "openssl 1.1.1w"} {
		if !slices.ContainsFunc(comps, func(c string) bool { return strings.HasSuffix(c, want) }) {
			t.Errorf("component %q missing in %q", want, comps)
		}
	}
	cats := map[finding.Category]int{}
	for _, f := range res.Findings {
		cats[f.Category]++
	}
	if cats[finding.CategoryManifest] == 0 || cats[finding.CategoryTracker] == 0 || cats[finding.CategorySecret] != 0 {
		t.Errorf("findings by category: %v", cats)
	}
}
