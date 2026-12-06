package axml

import (
	"reflect"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/android"
	"github.com/jarsight/jarsight/internal/android/pb"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

// TestParseProtoMatchesBinary checks that a document compiled to protobuf
// (app bundles) parses to the same tree as its binary XML form (APKs), so
// that the analyzers see no difference.
func TestParseProtoMatchesBinary(t *testing.T) {
	docs := []struct{ name, doc string }{
		{"manifest", manifest},
		{"text", `<widget xmlns:android="http://schemas.android.com/apk/res/android"><name>Cordova app</name><access origin="*"/></widget>`},
		{"negative int", `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="x"><uses-sdk android:minSdkVersion="-1"/></manifest>`},
	}
	for _, tc := range docs {
		t.Run(tc.name, func(t *testing.T) {
			bin := mustParse(t, encode(t, tc.doc, apkgen.AXMLOptions{}))
			// In binary XML, the data of a string value is its index in
			// the string pool: meaningless outside the file.
			var clearStringData func(*Element)
			clearStringData = func(el *Element) {
				for i := range el.Attrs {
					if el.Attrs[i].Value.Type == android.TypeString {
						el.Attrs[i].Value.Data = 0
					}
				}
				for _, c := range el.Children {
					clearStringData(c)
				}
			}
			clearStringData(bin.Root)
			proto, err := ParseProto(apkgen.MustProtoXML(t, tc.doc))
			if err != nil {
				t.Fatal(err)
			}
			if len(proto.Warnings) > 0 {
				t.Errorf("warnings: %v", proto.Warnings)
			}
			if !reflect.DeepEqual(bin.Root, proto.Root) {
				t.Errorf("trees differ:\nbinary: %s\nproto:  %s", dump(bin.Root), dump(proto.Root))
			}
		})
	}
}

func dump(el *Element) string {
	var b strings.Builder
	var walk func(*Element, int)
	walk = func(el *Element, depth int) {
		b.WriteString("\n" + strings.Repeat("  ", depth) + el.Name)
		for _, a := range el.Attrs {
			b.WriteString(" " + a.Name + "=" + strings.ReplaceAll(strings.TrimSpace(strings.ReplaceAll(fmtAttr(a), "\n", " ")), "  ", " "))
		}
		if el.Text != "" {
			b.WriteString(" text=" + el.Text)
		}
		for _, c := range el.Children {
			walk(c, depth+1)
		}
	}
	walk(el, 0)
	return b.String()
}

func fmtAttr(a Attr) string {
	return strings.Join([]string{a.Namespace, a.Value.Str, string(rune('0' + a.Value.Type%10))}, "|") + "#" + itoa(a.Value.Data) + "@" + itoa(a.ResID)
}

func itoa(v uint32) string {
	const digits = "0123456789abcdef"
	if v == 0 {
		return "0"
	}
	var s []byte
	for ; v > 0; v /= 16 {
		s = append([]byte{digits[v%16]}, s...)
	}
	return string(s)
}

func TestParseProtoLimits(t *testing.T) {
	// 100 nested elements, deeper than the limit of 10.
	el := new(pb.Encoder).String(3, "leaf")
	for range 100 {
		el = new(pb.Encoder).String(3, "e").Message(5, new(pb.Encoder).Message(1, el))
	}
	doc, err := ParseProtoWithLimits(new(pb.Encoder).Message(1, el).Encode(), Limits{MaxDepth: 10, MaxElements: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Warnings) == 0 {
		t.Error("no warning for a document deeper than the limit")
	}

	wide := new(pb.Encoder).String(3, "root")
	for range 50 {
		wide.Message(5, new(pb.Encoder).Message(1, new(pb.Encoder).String(3, "child")))
	}
	doc, err = ParseProtoWithLimits(new(pb.Encoder).Message(1, wide).Encode(), Limits{MaxDepth: 10, MaxElements: 20})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(doc.Root.Children); n != 19 {
		t.Errorf("kept %d children, want 19 (20 elements with the root)", n)
	}
}

func TestParseProtoMalformed(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"text only", new(pb.Encoder).String(2, "hi").Encode()},
		{"truncated", apkgen.MustProtoXML(t, manifest)[:40]},
		{"binary XML", encode(t, manifest, apkgen.AXMLOptions{})},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseProto(tc.data); err == nil {
				t.Error("no error")
			}
		})
	}
}

func FuzzParseProto(f *testing.F) {
	f.Add(apkgen.MustProtoXML(f, manifest))
	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := ParseProtoWithLimits(data, Limits{MaxDepth: 16, MaxElements: 1000})
		if err == nil && doc.Root == nil {
			t.Fatal("no error and no root")
		}
	})
}
