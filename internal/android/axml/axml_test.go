package axml

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/android"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

const manifest = `<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app" android:versionCode="42" android:versionName="1.2.3">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="34"/>
  <application android:debuggable="true" android:allowBackup="false"
      android:networkSecurityConfig="@0x7F0F0001" android:label="Ejemplo ñandú">
    <activity android:name=".MainActivity" android:exported="true"/>
    <service android:name=".Sync" android:exported="false"/>
  </application>
</manifest>`

func mustParse(t *testing.T, b []byte) *Document {
	t.Helper()
	doc, err := Parse(b)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return doc
}

func encode(t *testing.T, doc string, opts apkgen.AXMLOptions) []byte {
	t.Helper()
	b, err := apkgen.EncodeAXMLWith(doc, opts)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseManifest(t *testing.T) {
	variants := []struct {
		name string
		opts apkgen.AXMLOptions
	}{
		{"utf16", apkgen.AXMLOptions{}},
		{"utf8", apkgen.AXMLOptions{UTF8: true}},
		{"obfuscated names", apkgen.AXMLOptions{RenameAttrs: map[string]string{"debuggable": "a", "exported": "", "name": "zz"}}},
	}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			doc := mustParse(t, encode(t, manifest, v.opts))
			if len(doc.Warnings) != 0 {
				t.Errorf("warnings: %v", doc.Warnings)
			}
			root := doc.Root
			if root.Name != "manifest" || len(root.Children) != 2 {
				t.Fatalf("root = %s with %d children", root.Name, len(root.Children))
			}
			if a, ok := root.AttrByName("", "package"); !ok || a.Value.Str != "com.example.app" || a.ResID != 0 {
				t.Errorf("package attr = %+v, %v", a, ok)
			}
			if a, ok := root.AttrByID(android.AttrVersionCode); !ok || a.Value.Type != android.TypeIntDec || a.Value.Data != 42 {
				t.Errorf("versionCode = %+v, %v", a, ok)
			}

			app := root.ChildrenNamed("application")
			if len(app) != 1 {
				t.Fatalf("found %d application elements", len(app))
			}
			a, ok := app[0].AttrByID(android.AttrDebuggable)
			if !ok || a.Value.Type != android.TypeIntBool || a.Value.Data == 0 || a.Namespace != android.NS {
				t.Errorf("debuggable = %+v, %v", a, ok)
			}
			if want := v.opts.RenameAttrs["debuggable"]; want != "" && a.Name != want {
				t.Errorf("debuggable name = %q, want obfuscated %q", a.Name, want)
			}
			if a, ok := app[0].AttrByID(android.AttrNetworkSecurityConfig); !ok || !a.Value.IsReference() || a.Value.Data != 0x7f0f0001 {
				t.Errorf("networkSecurityConfig = %+v, %v", a, ok)
			}
			if a, ok := app[0].AttrByID(android.AttrLabel); !ok || a.Value.Str != "Ejemplo ñandú" {
				t.Errorf("label = %+v, %v", a, ok)
			}
			act := app[0].ChildrenNamed("activity")
			if len(act) != 1 {
				t.Fatal("activity not found")
			}
			if a, ok := act[0].AttrByID(android.AttrName); !ok || a.Value.Str != ".MainActivity" {
				t.Errorf("activity name = %+v, %v", a, ok)
			}
			if act[0].Line == 0 {
				t.Error("line number not set")
			}
		})
	}
}

func TestParseNoResourceMap(t *testing.T) {
	doc := mustParse(t, encode(t, manifest, apkgen.AXMLOptions{NoResourceMap: true}))
	app := doc.Root.ChildrenNamed("application")[0]
	if _, ok := app.AttrByID(android.AttrDebuggable); ok {
		t.Error("without a resource map no attribute should have an ID")
	}
	if a, ok := app.AttrByName(android.NS, "debuggable"); !ok || a.ResID != 0 {
		t.Errorf("debuggable by name = %+v, %v", a, ok)
	}
}

func TestParseText(t *testing.T) {
	doc := mustParse(t, encode(t, `<network-security-config>
  <domain-config cleartextTrafficPermitted="true">
    <domain includeSubdomains="true">example.com</domain>
  </domain-config>
</network-security-config>`, apkgen.AXMLOptions{}))
	d := doc.Root.Children[0].Children[0]
	if d.Name != "domain" || d.Text != "example.com" {
		t.Errorf("domain element = %s %q", d.Name, d.Text)
	}
	if a, ok := d.AttrByName("", "includeSubdomains"); !ok || a.Value.Type != android.TypeIntBool {
		t.Errorf("includeSubdomains = %+v, %v", a, ok)
	}
}

// chunks splits a document into copies of its header and top-level chunks.
func chunks(t *testing.T, b []byte) (header []byte, cs [][]byte) {
	t.Helper()
	hdr := int(binary.LittleEndian.Uint16(b[2:]))
	err := android.Children(b[hdr:], func(c android.Chunk) error {
		cs = append(cs, append([]byte(nil), c.Data...))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), b[:hdr]...), cs
}

// join reassembles a document, fixing the declared size.
func join(header []byte, cs [][]byte) []byte {
	out := append([]byte(nil), header...)
	for _, c := range cs {
		out = append(out, c...)
	}
	binary.LittleEndian.PutUint32(out[4:], uint32(len(out)))
	return out
}

func chunkOf(typ uint16, body []byte) []byte {
	b := make([]byte, 8, 8+len(body))
	binary.LittleEndian.PutUint16(b, typ)
	binary.LittleEndian.PutUint16(b[2:], 8)
	binary.LittleEndian.PutUint32(b[4:], uint32(8+len(body)))
	return append(b, body...)
}

// findChunk returns the index of the first chunk of the given type.
func findChunk(cs [][]byte, typ uint16) int {
	for i, c := range cs {
		if binary.LittleEndian.Uint16(c) == typ {
			return i
		}
	}
	return -1
}

func TestParseHostile(t *testing.T) {
	base := encode(t, manifest, apkgen.AXMLOptions{})

	tests := []struct {
		name        string
		build       func() []byte
		wantErr     error
		wantWarning string // substring of some warning; "" means none expected
		check       func(*testing.T, *Document)
	}{
		{
			name: "wrong file type",
			build: func() []byte {
				b := append([]byte(nil), base...)
				binary.LittleEndian.PutUint16(b, 0x0000)
				return b
			},
			wantWarning: "unexpected file chunk type",
		},
		{
			name: "declared size too big",
			build: func() []byte {
				b := append([]byte(nil), base...)
				binary.LittleEndian.PutUint32(b[4:], 0x7FFFFFFF)
				return b
			},
			wantWarning: "declared size",
		},
		{
			name: "declared size too small",
			build: func() []byte {
				b := append([]byte(nil), base...)
				binary.LittleEndian.PutUint32(b[4:], 4)
				return b
			},
			wantWarning: "declared size",
		},
		{
			name: "unknown chunk injected",
			build: func() []byte {
				h, cs := chunks(t, base)
				i := findChunk(cs, android.ChunkXMLStartElement)
				cs = append(cs[:i], append([][]byte{chunkOf(0x0777, []byte("junkjunk"))}, cs[i:]...)...)
				return join(h, cs)
			},
			wantWarning: "unknown chunk type 0x0777",
		},
		{
			name: "truncated after root",
			build: func() []byte {
				h, cs := chunks(t, base)
				i := findChunk(cs, android.ChunkXMLStartElement)
				b := join(h, cs[:i+3])
				return append(b, 0x02, 0x01, 0x10, 0x00, 0xFF, 0xFF) // half a chunk
			},
			check: func(t *testing.T, d *Document) {
				if d.Root.Name != "manifest" {
					t.Errorf("root = %q", d.Root.Name)
				}
			},
		},
		{
			name: "corrupt chunk after root keeps parsed part",
			build: func() []byte {
				h, cs := chunks(t, base)
				i := findChunk(cs, android.ChunkXMLStartElement)
				bad := chunkOf(0x0102, make([]byte, 8))
				binary.LittleEndian.PutUint32(bad[4:], 0xFFFFFF)
				b := join(h, cs[:i+1])
				b = append(b, bad...)
				binary.LittleEndian.PutUint32(b[4:], uint32(len(b)))
				return b
			},
			wantWarning: "parsing stopped early",
		},
		{
			name: "no string pool",
			build: func() []byte {
				h, cs := chunks(t, base)
				i := findChunk(cs, android.ChunkStringPool)
				return join(h, append(cs[:i:i], cs[i+1:]...))
			},
			wantErr: android.ErrMalformed,
		},
		{
			name:    "no elements",
			build:   func() []byte { h, cs := chunks(t, base); return join(h, cs[:2]) },
			wantErr: ErrNoRoot,
		},
		{
			name:    "too short",
			build:   func() []byte { return []byte{3, 0, 8} },
			wantErr: android.ErrMalformed,
		},
		{
			name: "attribute count overflows chunk",
			build: func() []byte {
				h, cs := chunks(t, base)
				i := findChunk(cs, android.ChunkXMLStartElement)
				binary.LittleEndian.PutUint16(cs[i][16+12:], 500)
				return join(h, cs)
			},
			wantWarning: "only 3 fit",
		},
		{
			name: "attribute size too small",
			build: func() []byte {
				h, cs := chunks(t, base)
				i := findChunk(cs, android.ChunkXMLStartElement)
				binary.LittleEndian.PutUint16(cs[i][16+10:], 4)
				return join(h, cs)
			},
			wantWarning: "attribute size 4 too small",
		},
		{
			name: "raw string differs from typed value",
			build: func() []byte {
				h, cs := chunks(t, base)
				i := findChunk(cs, android.ChunkXMLStartElement)
				root := cs[i]
				// attribute order: versionCode, versionName (IDs), then package.
				pkg := 16 + 20 + 2*20
				binary.LittleEndian.PutUint32(root[pkg+8:], 0) // raw -> string 0
				return join(h, cs)
			},
			wantWarning: "differs from typed value",
			check: func(t *testing.T, d *Document) {
				if a, _ := d.Root.AttrByName("", "package"); a.Value.Str != "com.example.app" {
					t.Errorf("package = %q; the typed value must win", a.Value.Str)
				}
			},
		},
		{
			name: "string reference out of range",
			build: func() []byte {
				h, cs := chunks(t, base)
				i := findChunk(cs, android.ChunkXMLStartElement)
				binary.LittleEndian.PutUint32(cs[i][16+4:], 99999) // element name
				return join(h, cs)
			},
			wantWarning: "out of range",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc, err := Parse(tt.build())
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if tt.wantWarning != "" {
				if !strings.Contains(strings.Join(doc.Warnings, "\n"), tt.wantWarning) {
					t.Errorf("warnings %q do not mention %q", doc.Warnings, tt.wantWarning)
				}
			}
			if tt.check != nil {
				tt.check(t, doc)
			}
		})
	}
}

func TestParseLimits(t *testing.T) {
	deep := strings.Repeat("<a>", 10) + strings.Repeat("</a>", 10)
	var wide strings.Builder
	wide.WriteString("<r>")
	for range 20 {
		wide.WriteString("<c/>")
	}
	wide.WriteString("</r>")

	tests := []struct {
		name        string
		doc         string
		limits      Limits
		wantWarning string
	}{
		{"depth", deep, Limits{MaxDepth: 5, MaxElements: 100}, "nesting deeper than 5"},
		{"elements", wide.String(), Limits{MaxDepth: 5, MaxElements: 10}, "more than 10 elements"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc, err := ParseWithLimits(encode(t, tt.doc, apkgen.AXMLOptions{}), tt.limits)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(doc.Warnings, "\n"), tt.wantWarning) {
				t.Errorf("warnings %q do not mention %q", doc.Warnings, tt.wantWarning)
			}
		})
	}
}

func TestWarningsCapped(t *testing.T) {
	h, cs := chunks(t, encode(t, manifest, apkgen.AXMLOptions{}))
	i := findChunk(cs, android.ChunkXMLStartElement)
	for n := range 200 {
		junk := chunkOf(uint16(0x0800+n), nil)
		cs = append(cs[:i], append([][]byte{junk}, cs[i:]...)...)
	}
	doc := mustParse(t, join(h, cs))
	if len(doc.Warnings) != maxWarnings+1 {
		t.Errorf("got %d warnings, want %d", len(doc.Warnings), maxWarnings+1)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(apkgen.MustAXML(f, manifest))
	f.Add(apkgen.MustAXML(f, `<a><b x="1">t</b></a>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := ParseWithLimits(data, Limits{MaxDepth: 16, MaxElements: 1000})
		if err != nil {
			return
		}
		if doc.Root == nil {
			t.Fatal("nil root without error")
		}
		if len(doc.Warnings) > maxWarnings+1 {
			t.Fatalf("%d warnings", len(doc.Warnings))
		}
		_ = fmt.Sprint(doc.Root.AttrByID(android.AttrDebuggable))
	})
}
