package mapping

import (
	"errors"
	"strings"
	"testing"
)

const sample = `# compiler: R8
# compiler_version: 8.13.17
# min_api: 24
# pg_map_id: a7b4ca67bd7d
# common_typos_disable
# {"id":"com.android.tools.r8.mapping","version":"2.2"}
com.example.App -> com.example.App:
# {"id":"sourceFile","fileName":"App.kt"}
    void onCreate() -> onCreate
okhttp3.OkHttpClient -> a.b:
    okhttp3.Dispatcher dispatcher -> a
    1:5:void <init>():10:14 -> <init>
okhttp3.OkHttpClient$Builder -> a.b$a:
com.example.Unused -> R8$$REMOVED$$CLASS$$0:
`

func TestParse(t *testing.T) {
	m, err := Parse(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != "a7b4ca67bd7d" || m.Compiler != "R8" {
		t.Errorf("ID = %q, Compiler = %q", m.ID, m.Compiler)
	}
	if m.Classes != 4 || m.Renamed() != 2 {
		t.Errorf("Classes = %d, Renamed = %d; want 4 and 2", m.Classes, m.Renamed())
	}
	tests := []struct {
		obf, want string
		ok        bool
	}{
		{"La/b;", "Lokhttp3/OkHttpClient;", true},
		{"La/b$a;", "Lokhttp3/OkHttpClient$Builder;", true},
		{"Lcom/example/App;", "", false},       // not renamed
		{"LR8$$REMOVED$$CLASS$$0;", "", false}, // removed by R8
		{"Lz/z;", "", false},
	}
	for _, tc := range tests {
		got, ok := m.Original([]byte(tc.obf))
		if ok != tc.ok || string(got) != tc.want {
			t.Errorf("Original(%s) = %q, %v; want %q, %v", tc.obf, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseFormats(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		wantErr error
		renamed int
		id      string
	}{
		{"ProGuard, no map ID, CRLF", "# compiler: ProGuard\r\ncom.a.B -> a:\r\n    int x -> a\r\n", nil, 1, ""},
		{"empty", "", ErrFormat, 0, ""},
		{"only comments", "# pg_map_id: abc\n", ErrFormat, 0, ""},
		{"text file", "hello world\ncom.a.B -> a:\n", ErrFormat, 0, ""},
		{"APK bytes", "PK\x03\x04\x14\x00binary", ErrFormat, 0, ""},
		{"bad ID ignored", "# pg_map_id: <script>\ncom.a.B -> a:\n", nil, 1, ""},
		{"odd line after start", "com.a.B -> a:\nnot a class line\ncom.a.C -> b:\n", nil, 2, ""},
		{"slashes rejected", "com/a/B -> a:\n", ErrFormat, 0, ""},
		{"long line skipped", "com.a.B -> a:\n    " + strings.Repeat("x", 3<<20) + "\ncom.a.C -> b:\n", nil, 2, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Parse(strings.NewReader(tc.in))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if m.Renamed() != tc.renamed || m.ID != tc.id {
				t.Errorf("Renamed = %d, ID = %q; want %d, %q", m.Renamed(), m.ID, tc.renamed, tc.id)
			}
		})
	}
}

func TestDEXMapID(t *testing.T) {
	marker := `~~R8{"backend":"dex","compilation-mode":"release","has-checksums":false,"min-api":24,"pg-map-id":"a7b4ca67bd7d","r8-mode":"full","version":"8.13.17"}`
	tests := []struct {
		name, dex, want string
	}{
		{"marker", "dex\n035\x00junk" + marker + "more", "a7b4ca67bd7d"},
		{"no marker", "dex\n035\x00junk", ""},
		{"D8, no map ID", `~~D8{"backend":"dex","compilation-mode":"debug","version":"8.13.17"}`, ""},
		{"unterminated", `~~R8{"pg-map-id":"abc"`, ""},
		{"not hex", `~~R8{"pg-map-id":"zz"}`, ""},
		{"ID outside the marker", `~~R8{"backend":"dex"} "pg-map-id":"abc"`, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := DEXMapID([]byte(tc.dex)); got != tc.want {
				t.Errorf("DEXMapID = %q, want %q", got, tc.want)
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	f.Add(sample)
	f.Fuzz(func(t *testing.T, in string) {
		m, err := Parse(strings.NewReader(in))
		if err == nil && m.Classes == 0 {
			t.Fatal("no error and no classes")
		}
	})
}
