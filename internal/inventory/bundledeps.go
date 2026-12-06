package inventory

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/jarsight/jarsight/internal/android/pb"
	"github.com/jarsight/jarsight/internal/finding"
)

// MethodBundleDependencies marks libraries read from the dependency list
// an app bundle carries for Google Play.
const MethodBundleDependencies = "bundle-dependencies"

// maxBundleDependencies caps the libraries read from one bundle.
const maxBundleDependencies = 100_000

// BundleDependencies reads the dependency list the Android Gradle plugin
// stores in an app bundle (BUNDLE-METADATA/com.android.tools.build.
// libraries/dependencies.pb): the Maven libraries resolved for the build,
// with exact versions. It lists what the build declared; R8 may have
// removed unused code from them.
//
//	message AppDependencies { repeated Library library = 1; ... }
//	message Library { oneof library_oneof { MavenLibrary maven_library = 1; } ... }
//	message MavenLibrary { string group_id = 1; string artifact_id = 2; ...; string version = 5; }
func BundleDependencies(data []byte, path string) ([]finding.Component, error) {
	var out []finding.Component
	seen := map[string]bool{}
	r := pb.NewReader(data)
	var f pb.Field
	for r.Next(&f) {
		if f.Num != 1 || f.Wire != pb.Bytes {
			continue
		}
		if len(out) >= maxBundleDependencies {
			return out, fmt.Errorf("more than %d dependencies; rest ignored", maxBundleDependencies)
		}
		lr := f.Message()
		var lf pb.Field
		for lr.Next(&lf) {
			if lf.Num != 1 || lf.Wire != pb.Bytes {
				continue
			}
			group, artifact, version := mavenLibrary(lf.Bytes)
			if !validCoordinate(group) || !validCoordinate(artifact) || !validCoordinate(version) {
				continue
			}
			key := group + ":" + artifact + ":" + version
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, finding.Component{
				Type:    finding.ComponentLibrary,
				Group:   group,
				Name:    artifact,
				Version: version,
				PURL:    finding.MavenPURL(group, artifact, version),
				Evidence: []finding.Evidence{{
					Method: MethodBundleDependencies, Path: path, Confidence: finding.ConfidenceHigh,
				}},
			})
		}
		if err := lr.Err(); err != nil {
			return out, fmt.Errorf("damaged dependency entry: %w", err)
		}
	}
	if err := r.Err(); err != nil {
		return out, err
	}
	return out, nil
}

func mavenLibrary(b []byte) (group, artifact, version string) {
	r := pb.NewReader(b)
	var f pb.Field
	for r.Next(&f) {
		if f.Wire != pb.Bytes {
			continue
		}
		switch f.Num {
		case 1:
			group = f.String()
		case 2:
			artifact = f.String()
		case 5:
			version = f.String()
		}
	}
	return group, artifact, version
}

// validCoordinate accepts Maven coordinates: printable, without spaces or
// separators, of reasonable length.
func validCoordinate(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return !unicode.IsPrint(r) || unicode.IsSpace(r) || r == ':' || r == '/' || r == '@'
	})
}
