package inventory

import (
	"testing"

	"github.com/jarsight/jarsight/internal/android/pb"
)

func mavenLib(group, artifact, version string) *pb.Encoder {
	return new(pb.Encoder).Message(1, new(pb.Encoder).String(1, group).String(2, artifact).String(3, "aar").String(5, version))
}

func TestBundleDependencies(t *testing.T) {
	deps := new(pb.Encoder).
		Message(1, mavenLib("com.squareup.okhttp3", "okhttp", "4.12.0")).
		Message(1, mavenLib("com.squareup.okhttp3", "okhttp", "4.12.0")). // duplicate
		Message(1, mavenLib("androidx.core", "core", "1.13.1")).
		Message(1, mavenLib("evil group", "x", "1")).                 // space
		Message(1, mavenLib("g", "a:b", "1")).                        // separator
		Message(1, mavenLib("g", "a", "")).                           // no version
		Message(1, new(pb.Encoder).String(2, "not a maven library")). // other library kind
		Message(2, new(pb.Encoder).Varint(1, 3)).                     // library_dependencies
		Encode()
	comps, err := BundleDependencies(deps, "deps.pb")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range comps {
		got = append(got, c.PURL)
		if c.Evidence[0].Method != MethodBundleDependencies || c.Evidence[0].Path != "deps.pb" {
			t.Errorf("evidence = %+v", c.Evidence)
		}
	}
	want := []string{"pkg:maven/com.squareup.okhttp3/okhttp@4.12.0", "pkg:maven/androidx.core/core@1.13.1"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("components = %v, want %v", got, want)
	}

	if _, err := BundleDependencies(deps[:len(deps)-3], "deps.pb"); err == nil {
		t.Error("no error for a truncated list")
	}
}

func FuzzBundleDependencies(f *testing.F) {
	f.Add(new(pb.Encoder).Message(1, mavenLib("g", "a", "1")).Encode())
	f.Fuzz(func(t *testing.T, data []byte) {
		comps, _ := BundleDependencies(data, "deps.pb")
		for _, c := range comps {
			if c.Version == "" || c.Group == "" || c.Name == "" {
				t.Fatalf("incomplete component %+v", c)
			}
		}
	})
}
