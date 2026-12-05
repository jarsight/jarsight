package inventory

import (
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/data"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

// TestEmbeddedRules validates data/libraries.json and runs every example
// and counterexample it declares.
func TestEmbeddedRules(t *testing.T) {
	set, err := loadRules(data.Libraries)
	if err != nil {
		t.Fatal(err)
	}
	all := append(slices.Clone(set.dex), set.native...)
	if len(all) == 0 {
		t.Fatal("no rules")
	}
	for _, r := range all {
		t.Run(r.ID, func(t *testing.T) {
			for _, ex := range r.Examples {
				got, ok := r.match([]byte(ex.String))
				if !ok || got != ex.Version {
					t.Errorf("example %q: got %q, %v; want %q", ex.String, got, ok, ex.Version)
				}
			}
			for _, ce := range r.Counterexamples {
				if got, ok := r.match([]byte(ce)); ok {
					t.Errorf("counterexample %q matched version %q", ce, got)
				}
			}
			// No other rule of the same source may claim this rule's examples.
			for _, other := range all {
				if other == r || other.Source != r.Source {
					continue
				}
				for _, ex := range r.Examples {
					if v, ok := other.match([]byte(ex.String)); ok && other.Requires == nil {
						t.Errorf("example %q also matches rule %s (version %q)", ex.String, other.ID, v)
					}
				}
			}
		})
	}
}

func TestLoadRulesErrors(t *testing.T) {
	const valid = `{"id":"x","source":"dex","group":"g.g","name":"n","anchor":"n/","pattern":"^n/(?P<version>[0-9.]+)$","confidence":"medium","verified":"n-1.0.jar","examples":[{"string":"n/1.0","version":"1.0"}]}`
	wrap := func(rules ...string) string { return `{"schema":1,"rules":[` + strings.Join(rules, ",") + `]}` }
	edit := func(from, to string) string { return wrap(strings.Replace(valid, from, to, 1)) }

	tests := []struct {
		name, in, wantErr string
	}{
		{"valid", wrap(valid), ""},
		{"bad JSON", `{`, "decode"},
		{"unknown field", edit(`"id":"x"`, `"id":"x","typo":1`), "unknown field"},
		{"wrong schema", `{"schema":2,"rules":[]}`, "schema"},
		{"duplicate id", wrap(valid, valid), "duplicate"},
		{"missing id", edit(`"id":"x"`, `"id":""`), "missing id"},
		{"bad source", edit(`"source":"dex"`, `"source":"apk"`), "source"},
		{"dex without group", edit(`"group":"g.g"`, `"group":""`), "group"},
		{"missing anchor", edit(`"anchor":"n/"`, `"anchor":""`), "anchor"},
		{"unverified", edit(`"verified":"n-1.0.jar"`, `"verified":""`), "verified"},
		{"no examples", edit(`"examples":[{"string":"n/1.0","version":"1.0"}]`, `"examples":[]`), "examples"},
		{"bad regex", edit(`[0-9.]+`, `[0-9.+`), "pattern"},
		{"no version group", edit(`(?P<version>[0-9.]+)`, `([0-9.]+)`), "version"},
		{"bad confidence", edit(`"confidence":"medium"`, `"confidence":"sure"`), "confidence"},
		{"bad cpe", edit(`"name":"n"`, `"name":"n","cpe":"openssl"`), "cpe"},
		{"example without anchor", edit(`"anchor":"n/"`, `"anchor":"zz"`), "anchor"},
		{"empty requires", edit(`"name":"n"`, `"name":"n","requires":[""]`), "requires"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadRules([]byte(tt.in))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

// elf returns a fake shared library: an ELF magic followed by the strings,
// NUL-separated, with binary noise in between, as in .rodata.
func elf(strs ...string) []byte {
	b := []byte("\x7fELF\x02\x01\x01\x00")
	for _, s := range strs {
		b = append(b, 0x01, 0xFE, 0x00)
		b = append(b, s...)
		b = append(b, 0x00)
	}
	return b
}

func TestStringDetectors(t *testing.T) {
	tests := []struct {
		name         string
		apk          func() *apkgen.APK
		want         []string // PURLs
		wantCPE      map[string]string
		wantWarnings []string
	}{
		{
			name: "libraries in several DEX files",
			apk: func() *apkgen.APK {
				return apkgen.New().
					DEX("classes.dex", "Lcom/example/Main;", "okhttp/4.12.0", "ExoPlayerLib/2.19.1").
					DEX("classes2.dex", "BouncyCastle Security Provider v1.78.1", "AndroidXMedia3/1.4.1").
					DEX("classes3.dex", "okhttp/4.12.0")
			},
			want: []string{
				"pkg:maven/androidx.media3/media3-common@1.4.1",
				"pkg:maven/com.google.android.exoplayer/exoplayer-common@2.19.1",
				"pkg:maven/com.squareup.okhttp3/okhttp@4.12.0",
				"pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1",
			},
		},
		{
			name: "DEX outside the loaded set is ignored",
			apk: func() *apkgen.APK {
				return apkgen.New().DEX("classes.dex", "x").DEX("assets/payload.dex", "okhttp/4.12.0")
			},
		},
		{
			name: "corrupt DEX",
			apk: func() *apkgen.APK {
				return apkgen.New().Add("classes.dex", []byte("not a dex at all, sorry, really not"))
			},
			wantWarnings: []string{"cannot read DEX string table"},
		},
		{
			name: "native libraries with CPE",
			apk: func() *apkgen.APK {
				return apkgen.New().
					AddStored("lib/arm64-v8a/libcrypto.so", elf("OpenSSL 1.1.1w  11 Sep 2023", "other")).
					AddStored("lib/armeabi-v7a/libcrypto.so", elf("OpenSSL 1.1.1w  11 Sep 2023")).
					AddStored("lib/arm64-v8a/libimg.so", elf(" libpng version 1.6.37 - April 14, 2019", "expat_2.4.7"))
			},
			want: []string{
				"pkg:generic/expat@2.4.7",
				"pkg:generic/libpng@1.6.37",
				"pkg:generic/openssl@1.1.1w",
			},
			wantCPE: map[string]string{
				"openssl": "cpe:2.3:a:openssl:openssl:1.1.1w:*:*:*:*:*:*:*",
				"expat":   "cpe:2.3:a:libexpat_project:libexpat:2.4.7:*:*:*:*:*:*:*",
			},
		},
		{
			name: "bare versions need markers",
			apk: func() *apkgen.APK {
				return apkgen.New().
					AddStored("lib/arm64-v8a/libsqlite.so", elf("3.45.1", "SQLite format 3")).
					AddStored("lib/arm64-v8a/libnomarker.so", elf("3.45.1", "1.3.1")).
					AddStored("lib/arm64-v8a/libz.so", elf("1.3.1", "incorrect header check", "invalid distance too far back"))
			},
			want: []string{"pkg:generic/sqlite@3.45.1", "pkg:generic/zlib@1.3.1"},
		},
		{
			name: "ambiguous bare versions are skipped",
			apk: func() *apkgen.APK {
				return apkgen.New().AddStored("lib/arm64-v8a/libmix.so",
					elf("1.2.13", "1.6.40", "incorrect header check", "invalid distance too far back"))
			},
			wantWarnings: []string{"zlib: 2 candidate versions"},
		},
		{
			// SQLCipher builds OpenSSL in: its bare "3.5.1" is OpenSSL's.
			name: "versions claimed by specific rules are not candidates",
			apk: func() *apkgen.APK {
				return apkgen.New().AddStored("lib/arm64-v8a/libsqlcipher.so",
					elf("3.49.1", "3.5.1", "OpenSSL 3.5.1 1 Jul 2025", "SQLite format 3"))
			},
			want: []string{"pkg:generic/openssl@3.5.1", "pkg:generic/sqlite@3.49.1"},
		},
		{
			name: "native strings in DEX and DEX strings in native code are not mixed",
			apk: func() *apkgen.APK {
				return apkgen.New().
					DEX("classes.dex", "OpenSSL 3.0.2 15 Mar 2022").
					AddStored("lib/x86/libfoo.so", elf("okhttp/4.12.0"))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := collect(t, tt.apk())
			if got := purls(res.Components); !slices.Equal(got, tt.want) {
				t.Errorf("components:\n got %v\nwant %v", got, tt.want)
			}
			for _, c := range res.Components {
				if want, ok := tt.wantCPE[c.Name]; ok && c.CPE != want {
					t.Errorf("%s CPE = %q, want %q", c.Name, c.CPE, want)
				}
				if c.Type == finding.ComponentNative && c.Group != "" {
					t.Errorf("native component with group: %+v", c)
				}
			}
			var msgs []string
			for _, w := range res.Warnings {
				msgs = append(msgs, w.Message)
			}
			if len(msgs) != len(tt.wantWarnings) {
				t.Fatalf("warnings = %q, want %d", msgs, len(tt.wantWarnings))
			}
			for i, want := range tt.wantWarnings {
				if !strings.Contains(msgs[i], want) {
					t.Errorf("warning %q does not mention %q", msgs[i], want)
				}
			}
		})
	}
}

func TestNativeEvidenceAcrossABIs(t *testing.T) {
	res := collect(t, apkgen.New().
		AddStored("lib/arm64-v8a/libcrypto.so", elf("OpenSSL 3.0.13 30 Jan 2024")).
		AddStored("lib/x86_64/libcrypto.so", elf("OpenSSL 3.0.13 30 Jan 2024")))
	if len(res.Components) != 1 {
		t.Fatalf("components = %v", purls(res.Components))
	}
	c := res.Components[0]
	if c.Type != finding.ComponentNative || len(c.Evidence) != 2 ||
		c.Evidence[0].Path != "lib/arm64-v8a/libcrypto.so" || c.Evidence[1].Method != MethodNativeString {
		t.Errorf("component = %+v", c)
	}
}
