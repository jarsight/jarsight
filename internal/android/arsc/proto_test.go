package arsc

import (
	"testing"

	"github.com/jarsight/jarsight/internal/android"
	"github.com/jarsight/jarsight/internal/android/pb"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

// TestParseProtoMatchesBinary checks that a table compiled to protobuf
// (app bundles) holds the same values and names as its binary form.
func TestParseProtoMatchesBinary(t *testing.T) {
	tbl, id := sampleTable()
	bin, err := Parse(tbl.Encode(apkgen.TableOptions{}))
	if err != nil {
		t.Fatal(err)
	}
	proto, err := ParseProto(tbl.EncodeProto())
	if err != nil {
		t.Fatal(err)
	}
	if len(proto.Warnings) != 0 {
		t.Errorf("warnings: %v", proto.Warnings)
	}
	if bin.Len() != proto.Len() {
		t.Errorf("Len = %d, binary has %d", proto.Len(), bin.Len())
	}
	for _, rid := range []uint32{id.nsc, id.appName, id.onlyES, id.debug, id.release, id.code, id.alias, id.aliasOfAlias, id.dangling, id.loopA, id.loopB} {
		bv, bok := bin.Lookup(rid)
		pv, pok := proto.Lookup(rid)
		if bv.Type == android.TypeString {
			bv.Data = 0 // index in the binary string pool
		}
		if bok != pok || bv != pv {
			t.Errorf("Lookup(%#x) = %+v, %v; binary %+v, %v", rid, pv, pok, bv, bok)
		}
		if bin.Name(rid) != proto.Name(rid) {
			t.Errorf("Name(%#x) = %q; binary %q", rid, proto.Name(rid), bin.Name(rid))
		}
		br, bok := bin.Resolve(android.Value{Type: android.TypeReference, Data: rid})
		pr, pok := proto.Resolve(android.Value{Type: android.TypeReference, Data: rid})
		if br.Type == android.TypeString {
			br.Data = 0
		}
		if bok != pok || br != pr {
			t.Errorf("Resolve(%#x) = %+v, %v; binary %+v, %v", rid, pr, pok, br, bok)
		}
	}
	strs := func(tb *Table) map[uint32]string {
		m := map[uint32]string{}
		tb.ForEachString(func(id uint32, _, s string) { m[id] = s })
		return m
	}
	if b, p := strs(bin), strs(proto); len(b) != len(p) {
		t.Errorf("ForEachString: %v; binary %v", p, b)
	}
}

func TestParseProtoMalformed(t *testing.T) {
	tests := []struct {
		name     string
		data     []byte
		wantErr  bool
		warnings bool
	}{
		{"empty", nil, false, true},
		{"truncated", (func() []byte { tbl, _ := sampleTable(); return tbl.EncodeProto()[:30] })(), true, false},
		{"bad package ID", new(pb.Encoder).Message(2, new(pb.Encoder).Message(1, new(pb.Encoder).Varint(1, 0x1ff))).Encode(), false, true},
		{"bad type ID", new(pb.Encoder).Message(2, new(pb.Encoder).Message(3, new(pb.Encoder).String(2, "string"))).Encode(), false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			table, err := ParseProto(tc.data)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			if err == nil && (len(table.Warnings) > 0) != tc.warnings {
				t.Errorf("warnings = %v", table.Warnings)
			}
		})
	}
}

func FuzzParseProto(f *testing.F) {
	tbl, _ := sampleTable()
	f.Add(tbl.EncodeProto())
	f.Fuzz(func(_ *testing.T, data []byte) {
		table, err := ParseProto(data)
		if err == nil {
			table.ForEachString(func(uint32, string, string) {})
		}
	})
}
