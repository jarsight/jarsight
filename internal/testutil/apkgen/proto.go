package apkgen

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/android"
	"github.com/jarsight/jarsight/internal/android/pb"
)

// EncodeProtoXML compiles an XML document to aapt2's protobuf format
// (XmlNode in Resources.proto), as found in Android App Bundles. It
// accepts the same documents as EncodeAXML: android:* attributes get
// their resource ID, and "true", "false", integers and "@0x7f010000"
// references are compiled to typed values.
func EncodeProtoXML(doc string) ([]byte, error) {
	root, nss, err := parseXML(doc)
	if err != nil {
		return nil, err
	}
	el := protoElement(root)
	for _, ns := range nss {
		// XmlNamespace { string prefix = 1; string uri = 2; }
		el.Message(1, new(pb.Encoder).String(1, ns.prefix).String(2, ns.uri))
	}
	return protoNode(el, root.line).Encode(), nil
}

// MustProtoXML is EncodeProtoXML for tests.
func MustProtoXML(tb testing.TB, doc string) []byte {
	tb.Helper()
	b, err := EncodeProtoXML(doc)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func protoNode(el *pb.Encoder, line int) *pb.Encoder {
	return new(pb.Encoder).Message(1, el).Message(3, new(pb.Encoder).Varint(1, uint64(line)))
}

func protoElement(n *xmlNode) *pb.Encoder {
	el := new(pb.Encoder).String(2, n.name.Space).String(3, n.name.Local)
	for _, a := range orderedAttrs(n.attrs) {
		at := new(pb.Encoder).String(1, a.Name.Space).String(2, a.Name.Local).String(3, a.Value)
		if id, ok := attrID(a); ok {
			at.Varint(5, uint64(id))
		}
		if kind, data := valueType(a.Value); kind != typeString {
			at.Message(6, protoItem(ResValue{kind: kind, data: data}))
		}
		el.Message(4, at)
	}
	if n.text != "" {
		el.Message(5, new(pb.Encoder).String(2, n.text))
	}
	for _, c := range n.children {
		el.Message(5, protoNode(protoElement(c), c.line))
	}
	return el
}

// protoItem encodes a value as an Item of Resources.proto.
func protoItem(v ResValue) *pb.Encoder {
	switch v.kind {
	case android.TypeReference:
		return new(pb.Encoder).Message(1, new(pb.Encoder).Varint(2, uint64(v.data)))
	case android.TypeIntBool:
		return new(pb.Encoder).Message(7, new(pb.Encoder).Varint(8, boolVarint(v.data != 0)))
	case android.TypeIntDec:
		// int32 in protobuf: negative values are sign-extended to 64 bits.
		n := uint64(v.data)
		if v.data&0x80000000 != 0 {
			n |= 0xFFFFFFFF_00000000
		}
		return new(pb.Encoder).Message(7, new(pb.Encoder).Varint(6, n))
	}
	return new(pb.Encoder).Message(2, new(pb.Encoder).String(1, v.str))
}

func boolVarint(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

// EncodeProto returns the table in aapt2's protobuf format (ResourceTable
// in Resources.proto), the resources.pb of an app bundle module. Locales
// other than the default are written as a Configuration with only the
// locale set.
func (t *Table) EncodeProto() []byte {
	pkg := new(pb.Encoder).
		Message(1, new(pb.Encoder).Varint(1, 0x7f)).
		String(2, t.pkgName)
	for ti, rt := range t.types {
		typ := new(pb.Encoder).
			Message(1, new(pb.Encoder).Varint(1, uint64(ti+1))).
			String(2, rt.name)
		for ei, e := range rt.entries {
			ent := new(pb.Encoder).
				Message(1, new(pb.Encoder).Varint(1, uint64(ei))).
				String(2, e.name)
			for _, locale := range sortedKeys(e.values) {
				// Configuration { ...; string locale = 4 (bcp47 tag); ... }
				cfg := new(pb.Encoder)
				if locale != "" {
					cfg.String(4, locale)
				}
				// ConfigValue { Configuration config = 1; Value value = 2; }
				// Value { ...; Item item = 4; }
				ent.Message(6, new(pb.Encoder).
					Message(1, cfg).
					Message(2, new(pb.Encoder).Message(4, protoItem(e.values[locale]))))
			}
			typ.Message(3, ent)
		}
		pkg.Message(3, typ)
	}
	return new(pb.Encoder).Message(2, pkg).Encode()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// Bundle builds an Android App Bundle (.aab). Modules are added with
// Module; the result is a zip like the one bundletool produces.
type Bundle struct {
	apk *APK
}

// NewBundle returns a bundle holding only BundleConfig.pb.
func NewBundle() *Bundle {
	// BundleConfig { Bundletool bundletool = 1 { string version = 2; } }
	cfg := new(pb.Encoder).Message(1, new(pb.Encoder).String(2, "1.18.1")).Encode()
	return &Bundle{apk: New().Add("BundleConfig.pb", cfg)}
}

// Module adds the files of a module, given with their APK names
// (AndroidManifest.xml as text, classes.dex, lib/..., assets/...,
// META-INF/*.version...): they are stored where a bundle keeps them.
// The manifest is compiled to protobuf XML; resources, if not nil, is
// stored as resources.pb.
func (b *Bundle) Module(tb testing.TB, name, manifest string, resources *Table, files map[string][]byte) *Bundle {
	tb.Helper()
	b.apk.Add(name+"/manifest/AndroidManifest.xml", MustProtoXML(tb, manifest))
	if resources != nil {
		b.apk.Add(name+"/resources.pb", resources.EncodeProto())
	}
	for _, f := range sortedKeys(files) {
		var dst string
		switch {
		case strings.HasSuffix(f, ".dex") && !strings.Contains(f, "/"):
			dst = "dex/" + f
		case strings.HasPrefix(f, "lib/"), strings.HasPrefix(f, "assets/"), strings.HasPrefix(f, "res/"):
			dst = f
		default:
			dst = "root/" + f
		}
		b.apk.Add(name+"/"+dst, files[f])
	}
	return b
}

// XML adds a compiled XML file (e.g. res/xml/network_security_config.xml)
// to a module, in protobuf format.
func (b *Bundle) XML(tb testing.TB, module, name, doc string) *Bundle {
	tb.Helper()
	b.apk.Add(module+"/"+name, MustProtoXML(tb, doc))
	return b
}

// Add adds a file with its path in the bundle, e.g. BUNDLE-METADATA/....
func (b *Bundle) Add(name string, data []byte) *Bundle {
	b.apk.Add(name, data)
	return b
}

// Dependencies adds the dependency list the Android Gradle plugin stores
// for Google Play, from "group:artifact:version" coordinates.
func (b *Bundle) Dependencies(coords ...string) *Bundle {
	deps := new(pb.Encoder)
	for _, c := range coords {
		parts := strings.SplitN(c, ":", 3)
		for len(parts) < 3 {
			parts = append(parts, "")
		}
		// AppDependencies { repeated Library library = 1; }
		// Library { MavenLibrary maven_library = 1; }
		// MavenLibrary { group_id = 1; artifact_id = 2; packaging = 3; version = 5; }
		lib := new(pb.Encoder).String(1, parts[0]).String(2, parts[1]).String(3, "aar").String(5, parts[2])
		deps.Message(1, new(pb.Encoder).Message(1, lib))
	}
	return b.Add("BUNDLE-METADATA/com.android.tools.build.libraries/dependencies.pb", deps.Encode())
}

// Bytes returns the bundle as a zip archive.
func (b *Bundle) Bytes(tb testing.TB) []byte {
	tb.Helper()
	return b.apk.Bytes(tb)
}

// WriteFile writes the bundle to a temporary .aab file and returns its path.
func (b *Bundle) WriteFile(tb testing.TB) string {
	tb.Helper()
	path := filepath.Join(tb.TempDir(), "app.aab")
	if err := os.WriteFile(path, b.Bytes(tb), 0o600); err != nil {
		tb.Fatal(err)
	}
	return path
}
