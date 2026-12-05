package apkgen

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/shogo82148/androidbinary"
)

// elem is a namespace-resolved, order-insensitive view of an XML element.
type elem struct {
	Name     string
	Attrs    map[string]string
	Children []elem
}

func parseTree(t *testing.T, r io.Reader) elem {
	t.Helper()
	dec := xml.NewDecoder(r)
	var stack []*elem
	var root elem
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("parse XML: %v", err)
		}
		switch tt := tok.(type) {
		case xml.StartElement:
			e := elem{Name: tt.Name.Local, Attrs: map[string]string{}}
			for _, a := range tt.Attr {
				if a.Name.Space == "xmlns" {
					continue
				}
				e.Attrs[a.Name.Space+"|"+a.Name.Local] = a.Value
			}
			if len(stack) == 0 {
				root = e
				stack = append(stack, &root)
			} else {
				p := stack[len(stack)-1]
				p.Children = append(p.Children, e)
				stack = append(stack, &p.Children[len(p.Children)-1])
			}
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		}
	}
	return root
}

func equalTree(a, b elem) bool {
	if a.Name != b.Name || !maps.Equal(a.Attrs, b.Attrs) || len(a.Children) != len(b.Children) {
		return false
	}
	for i := range a.Children {
		if !equalTree(a.Children[i], b.Children[i]) {
			return false
		}
	}
	return true
}

const sampleManifest = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app" android:versionCode="42" android:versionName="1.2.3">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="34"/>
  <application android:debuggable="true" android:allowBackup="false"
      android:usesCleartextTraffic="true" android:networkSecurityConfig="@0x7F0F0001"
      android:label="Ejemplo ñandú 日本">
    <activity android:name=".MainActivity" android:exported="true"/>
    <service android:name="com.example.app.SyncService" android:exported="true"
        android:permission="com.example.app.SYNC"/>
    <provider android:name="Prov" android:authorities="com.example.app.prov" android:customThing="x"/>
  </application>
</manifest>`

// Negative integers are not round-tripped: androidbinary prints TYPE_INT_DEC
// data as unsigned, while Android reads it as signed two's complement.
func TestEncodeAXMLRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		doc  string
	}{
		{"manifest", sampleManifest},
		{"no namespace", `<network-security-config><base-config cleartextTrafficPermitted="true"><trust-anchors><certificates src="user"/></trust-anchors></base-config></network-security-config>`},
		{"namespace on child", `<a><b xmlns:android="http://schemas.android.com/apk/res/android" android:name="x"/></a>`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bin, err := EncodeAXML(tt.doc)
			if err != nil {
				t.Fatalf("EncodeAXML: %v", err)
			}
			f, err := androidbinary.NewXMLFile(bytes.NewReader(bin))
			if err != nil {
				t.Fatalf("androidbinary could not decode output: %v", err)
			}
			got := parseTree(t, f.Reader())
			want := parseTree(t, strings.NewReader(tt.doc))
			if !equalTree(got, want) {
				t.Errorf("round trip mismatch\n got: %+v\nwant: %+v", got, want)
			}
		})
	}
}

func TestEncodeAXMLErrors(t *testing.T) {
	tests := []struct {
		name string
		doc  string
	}{
		{"empty", ``},
		{"malformed", `<a><b></a>`},
		{"text outside root", `<a/>hello`},
		{"default namespace", `<a xmlns="urn:x"/>`},
		{"undeclared prefix", `<a foo:bar="1"/>`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := EncodeAXML(tt.doc); err == nil {
				t.Errorf("EncodeAXML(%q) succeeded, want error", tt.doc)
			}
		})
	}
}

// TestEncodeAXMLStructure checks properties a parser relying on resource IDs
// needs: the resource map lists the framework IDs, sorted, aligned with the
// first entries of the string pool, and typed values use the right types.
func TestEncodeAXMLStructure(t *testing.T) {
	bin, err := EncodeAXML(sampleManifest)
	if err != nil {
		t.Fatal(err)
	}
	le16 := func(off int) uint16 { return binary.LittleEndian.Uint16(bin[off:]) }
	le32 := func(off int) uint32 { return binary.LittleEndian.Uint32(bin[off:]) }

	if le16(0) != chunkXML || int(le32(4)) != len(bin) {
		t.Fatalf("bad XML header: type=%#x size=%d len=%d", le16(0), le32(4), len(bin))
	}

	var (
		poolStrings []string
		resIDs      []uint32
		types       = map[string]uint8{}
	)
	for off := 8; off < len(bin); off += int(le32(off + 4)) {
		switch le16(off) {
		case chunkStringPool:
			count, start := int(le32(off+8)), int(le32(off+20))
			for i := range count {
				p := off + start + int(le32(off+28+4*i))
				n := int(le16(p))
				units := make([]uint16, n)
				for j := range n {
					units[j] = le16(p + 2 + 2*j)
				}
				poolStrings = append(poolStrings, string(utf16Decode(units)))
			}
		case chunkXMLResourceMap:
			for p := off + 8; p < off+int(le32(off+4)); p += 4 {
				resIDs = append(resIDs, le32(p))
			}
		case chunkXMLStartElem:
			count := int(le16(off + 28))
			for i := range count {
				a := off + 36 + 20*i
				types[poolStrings[le32(a+4)]] = bin[a+15]
			}
		}
	}

	if !slices.IsSorted(resIDs) || len(resIDs) == 0 {
		t.Fatalf("resource map not sorted or empty: %#x", resIDs)
	}
	for i, id := range resIDs {
		want, ok := AndroidAttrID(poolStrings[i])
		if !ok || want != id {
			t.Errorf("resource map[%d] = %#x for %q, want %#x", i, id, poolStrings[i], want)
		}
	}
	if slices.Contains(poolStrings[:len(resIDs)], "customThing") {
		t.Error("unknown attribute customThing must not be in the resource map")
	}

	wantTypes := map[string]uint8{
		"debuggable":            typeIntBool,
		"minSdkVersion":         typeIntDec,
		"networkSecurityConfig": typeReference,
		"name":                  typeString,
		"package":               typeString,
	}
	for attr, want := range wantTypes {
		if types[attr] != want {
			t.Errorf("attribute %s has type %#x, want %#x", attr, types[attr], want)
		}
	}
}

func utf16Decode(u []uint16) []rune {
	var out []rune
	for i := 0; i < len(u); i++ {
		r := rune(u[i])
		if r >= 0xD800 && r < 0xDC00 && i+1 < len(u) {
			r = (r-0xD800)<<10 + (rune(u[i+1]) - 0xDC00) + 0x10000
			i++
		}
		out = append(out, r)
	}
	return out
}
