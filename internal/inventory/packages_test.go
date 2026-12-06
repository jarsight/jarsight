package inventory

import (
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/data"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

func classes(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = prefix + ".C" + string(rune('A'+i))
	}
	return out
}

func TestPackageDetection(t *testing.T) {
	tests := []struct {
		name string
		apk  func() *apkgen.APK
		want []string
	}{
		{"glide without version", func() *apkgen.APK {
			return apkgen.New().Classes("classes.dex", classes("com.bumptech.glide.load", 3)...)
		}, []string{"pkg:maven/com.github.bumptech.glide/glide"}},
		{"too few classes", func() *apkgen.APK {
			return apkgen.New().Classes("classes.dex", classes("com.bumptech.glide", 2)...)
		}, nil},
		{"classes spread over DEX files", func() *apkgen.APK {
			return apkgen.New().Classes("classes.dex", classes("org.jsoup.nodes", 2)...).
				Classes("classes2.dex", classes("org.jsoup.parser", 1)...)
		}, []string{"pkg:maven/org.jsoup/jsoup"}},
		{"most specific package wins", func() *apkgen.APK {
			return apkgen.New().Classes("classes.dex", classes("retrofit2.converter.gson", 3)...)
		}, []string{"pkg:maven/com.squareup.retrofit2/converter-gson"}},
		{"versioned detection wins", func() *apkgen.APK {
			return apkgen.New().Classes("classes.dex", classes("okhttp3.internal", 5)...).
				DEX("classes2.dex", "okhttp/4.12.0")
		}, []string{"pkg:maven/com.squareup.okhttp3/okhttp@4.12.0"}},
		{"package boundary", func() *apkgen.APK {
			return apkgen.New().Classes("classes.dex", classes("org.jsoupextra", 5)...)
		}, nil},
		{"obfuscated", func() *apkgen.APK {
			return apkgen.New().Classes("classes.dex", "a.a.a", "a.a.b", "a.b.c", "b.a")
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := collect(t, tt.apk())
			if got := purls(res.Components); !slices.Equal(got, tt.want) {
				t.Errorf("components = %v, want %v", got, tt.want)
			}
			for _, c := range res.Components {
				if c.Version == "" && (len(c.Evidence) == 0 || c.Evidence[0].Method != MethodDEXPackage) {
					t.Errorf("evidence = %+v", c.Evidence)
				}
			}
			if len(res.Warnings) != 0 {
				t.Errorf("warnings = %v", res.Warnings)
			}
		})
	}
}

func TestEmbeddedPackageRules(t *testing.T) {
	m, err := loadPackageRules(data.LibraryPackages)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.rules) < 40 {
		t.Errorf("only %d rules", len(m.rules))
	}
	for _, r := range m.rules {
		if !strings.Contains(r.Verified, "Maven Central") {
			t.Errorf("%s:%s: verified = %q", r.Group, r.Name, r.Verified)
		}
	}
}

func TestLoadPackageRulesRejects(t *testing.T) {
	tests := map[string]string{
		"unknown field":  `{"schema":1,"libraries":[{"group":"a","name":"b","packages":["a.b"],"verified":"x","oops":1}]}`,
		"schema":         `{"schema":2,"libraries":[]}`,
		"no verified":    `{"schema":1,"libraries":[{"group":"a","name":"b","packages":["a.b"]}]}`,
		"no packages":    `{"schema":1,"libraries":[{"group":"a","name":"b","verified":"x"}]}`,
		"bad package":    `{"schema":1,"libraries":[{"group":"a","name":"b","packages":["A/b"],"verified":"x"}]}`,
		"too short":      `{"schema":1,"libraries":[{"group":"a","name":"b","packages":["ab"],"verified":"x"}]}`,
		"duplicate lib":  `{"schema":1,"libraries":[{"group":"a","name":"b","packages":["a.b"],"verified":"x"},{"group":"a","name":"b","packages":["a.c"],"verified":"x"}]}`,
		"shared package": `{"schema":1,"libraries":[{"group":"a","name":"b","packages":["a.b"],"verified":"x"},{"group":"a","name":"c","packages":["a.b"],"verified":"x"}]}`,
		"negative min":   `{"schema":1,"libraries":[{"group":"a","name":"b","packages":["a.b"],"minClasses":-1,"verified":"x"}]}`,
	}
	for name, raw := range tests {
		if _, err := loadPackageRules([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPackageMatch(t *testing.T) {
	m := defaultPackageRules()
	name := func(desc string) string {
		i, ok := m.match([]byte(desc))
		if !ok {
			return ""
		}
		return m.rules[i].Name
	}
	for desc, want := range map[string]string{
		"Lcom/bumptech/glide/Glide;":                      "glide",
		"Lcom/bumptech/glide/integration/okhttp3/Loader;": "okhttp3-integration",
		"Lokhttp3/logging/HttpLoggingInterceptor;":        "logging-interceptor",
		"Lokhttp3/OkHttpClient;":                          "okhttp",
		"Lio/reactivex/internal/operators/flowable/Foo;":  "rxjava",
		"Lio/reactivex/Flowable;":                         "",
		"Lcom/example/App;":                               "",
		"I":                                               "",
		"Lnoslash;":                                       "",
	} {
		if got := name(desc); got != want {
			t.Errorf("%s = %q, want %q", desc, got, want)
		}
	}
}

func FuzzPackageMatch(f *testing.F) {
	m := defaultPackageRules()
	f.Add([]byte("Lcom/bumptech/glide/Glide;"))
	f.Add([]byte("L/////////////////////////////;"))
	f.Fuzz(func(t *testing.T, desc []byte) {
		if i, ok := m.match(desc); ok && (i < 0 || i >= len(m.rules)) {
			t.Fatalf("rule index %d out of range", i)
		}
	})
}
