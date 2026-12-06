package arsc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/android"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

type ids struct {
	nsc, appName, debug, release, code, alias, aliasOfAlias, onlyES, dangling, loopA, loopB uint32
}

func sampleTable() (*apkgen.Table, ids) {
	tbl := apkgen.NewTable("com.example.app")
	var i ids
	i.nsc = tbl.Add("xml", "network_security_config", apkgen.StrValue("res/xml/network_security_config.xml"))
	i.appName = tbl.Add("string", "app_name", apkgen.StrValue("Ejemplo ñandú"))
	tbl.Set("string", "app_name", "es", apkgen.StrValue("Ejemplo (es)"))
	i.onlyES = tbl.Set("string", "only_es", "es", apkgen.StrValue("solo"))
	i.debug = tbl.Add("bool", "debug", apkgen.BoolValue(true))
	i.release = tbl.Add("bool", "release", apkgen.BoolValue(false))
	i.code = tbl.Add("integer", "code", apkgen.IntValue(-7))
	i.alias = tbl.Add("bool", "alias", apkgen.RefValue(i.debug))
	i.aliasOfAlias = tbl.Add("bool", "alias2", apkgen.RefValue(i.alias))
	i.dangling = tbl.Add("bool", "dangling", apkgen.RefValue(0x7f7f0000))
	i.loopA = tbl.Add("bool", "loop_a", apkgen.RefValue(0x7f030006)) // loop_b, assigned next
	i.loopB = tbl.Add("bool", "loop_b", apkgen.RefValue(i.loopA))
	return tbl, i
}

func TestParse(t *testing.T) {
	variants := map[string]apkgen.TableOptions{
		"dense":    {},
		"utf8":     {UTF8: true},
		"sparse":   {Sparse: true},
		"offset16": {Offset16: true},
		"compact":  {Compact: true},
		"all":      {Sparse: true, Compact: true, UTF8: true},
	}
	for name, opts := range variants {
		t.Run(name, func(t *testing.T) {
			tbl, id := sampleTable()
			if id.loopB != 0x7f030006 {
				t.Fatalf("test setup: loop_b = %#x", id.loopB)
			}
			table, err := Parse(tbl.Encode(opts))
			if err != nil {
				t.Fatal(err)
			}
			if len(table.Warnings) != 0 {
				t.Errorf("warnings: %v", table.Warnings)
			}

			lookups := []struct {
				id   uint32
				want android.Value
			}{
				{id.nsc, android.Value{Type: android.TypeString, Data: 0, Str: "res/xml/network_security_config.xml"}},
				{id.appName, android.Value{Type: android.TypeString, Data: 1, Str: "Ejemplo ñandú"}}, // default wins over "es"
				{id.onlyES, android.Value{Type: android.TypeString, Data: 3, Str: "solo"}},           // only config available
				{id.debug, android.Value{Type: android.TypeIntBool, Data: 0xFFFFFFFF}},
				{id.release, android.Value{Type: android.TypeIntBool, Data: 0}},
				{id.code, android.Value{Type: android.TypeIntDec, Data: 0xFFFFFFF9}},
				{id.alias, android.Value{Type: android.TypeReference, Data: id.debug}},
			}
			for _, l := range lookups {
				got, ok := table.Lookup(l.id)
				if !ok {
					t.Errorf("Lookup(%#x) not found", l.id)
					continue
				}
				// String pool indices depend on insertion order; compare them
				// only through the decoded string.
				if l.want.Type == android.TypeString {
					got.Data, l.want.Data = 0, 0
				}
				if got != l.want {
					t.Errorf("Lookup(%#x) = %+v, want %+v", l.id, got, l.want)
				}
			}
			if _, ok := table.Lookup(0x7f7f0000); ok {
				t.Error("Lookup of a missing ID succeeded")
			}
			if got := table.Name(id.nsc); got != "xml/network_security_config" {
				t.Errorf("Name = %q", got)
			}
		})
	}
}

func TestForEachString(t *testing.T) {
	tbl, id := sampleTable()
	table, err := Parse(tbl.Encode(apkgen.TableOptions{}))
	if err != nil {
		t.Fatal(err)
	}
	got := map[uint32]string{}
	table.ForEachString(func(rid uint32, name, s string) { got[rid] = name + "=" + s })
	want := map[uint32]string{
		id.nsc:     "xml/network_security_config=res/xml/network_security_config.xml",
		id.appName: "string/app_name=Ejemplo ñandú",
		id.onlyES:  "string/only_es=solo",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%#x = %q, want %q", k, got[k], v)
		}
	}
}

func TestResolve(t *testing.T) {
	tbl, id := sampleTable()
	table, err := Parse(tbl.Encode(apkgen.TableOptions{}))
	if err != nil {
		t.Fatal(err)
	}
	ref := func(to uint32) android.Value { return android.Value{Type: android.TypeReference, Data: to} }
	tests := []struct {
		name     string
		in       android.Value
		wantOK   bool
		wantType uint8
	}{
		{"plain value", android.Value{Type: android.TypeIntBool, Data: 1}, true, android.TypeIntBool},
		{"one hop", ref(id.debug), true, android.TypeIntBool},
		{"two hops", ref(id.alias), true, android.TypeIntBool},
		{"three hops", ref(id.aliasOfAlias), true, android.TypeIntBool},
		{"missing", ref(0x7f7f0001), false, android.TypeReference},
		{"dangling chain", ref(id.dangling), false, android.TypeReference},
		{"cycle", ref(id.loopA), false, android.TypeReference},
		{"null reference is a value", ref(0), true, android.TypeReference},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := table.Resolve(tt.in)
			if ok != tt.wantOK || got.Type != tt.wantType {
				t.Errorf("Resolve(%+v) = %+v, %v; want type %#x, %v", tt.in, got, ok, tt.wantType, tt.wantOK)
			}
		})
	}
}

func TestParseHostile(t *testing.T) {
	tbl, _ := sampleTable()
	base := tbl.Encode(apkgen.TableOptions{})
	// Offsets inside the generated file (single package).
	poolSize := int(binary.LittleEndian.Uint32(base[12+4:]))
	pkgOff := 12 + poolSize

	firstTypeChunk := func(b []byte) int {
		off := pkgOff + 288
		for off < len(b) {
			if binary.LittleEndian.Uint16(b[off:]) == android.ChunkTableType {
				return off
			}
			off += int(binary.LittleEndian.Uint32(b[off+4:]))
		}
		t.Fatal("no type chunk")
		return 0
	}

	tests := []struct {
		name        string
		mutate      func([]byte) []byte
		wantErr     bool
		wantWarning string
	}{
		{"wrong file type", func(b []byte) []byte { binary.LittleEndian.PutUint16(b, 0); return b }, false, "unexpected file chunk type"},
		{"size too big", func(b []byte) []byte { binary.LittleEndian.PutUint32(b[4:], 1<<30); return b }, false, "declared size"},
		{"too short", func(b []byte) []byte { return b[:10] }, true, ""},
		{"no package", func(b []byte) []byte { b = b[:pkgOff]; binary.LittleEndian.PutUint32(b[4:], uint32(len(b))); return b }, true, ""},
		{"entry count overflow", func(b []byte) []byte {
			binary.LittleEndian.PutUint32(b[firstTypeChunk(b)+12:], 1<<20)
			return b
		}, false, "entries declared"},
		{"entry offset out of bounds", func(b []byte) []byte {
			tc := firstTypeChunk(b)
			hdr := int(binary.LittleEndian.Uint16(b[tc+2:]))
			binary.LittleEndian.PutUint32(b[tc+hdr:], 0x00FFFFF0)
			return b
		}, false, "out of bounds"},
		{"entries start out of bounds", func(b []byte) []byte {
			binary.LittleEndian.PutUint32(b[firstTypeChunk(b)+16:], 1<<30)
			return b
		}, false, "entries start"},
		{"package truncated", func(b []byte) []byte {
			b = b[:len(b)-10]
			binary.LittleEndian.PutUint32(b[4:], uint32(len(b)))
			return b
		}, true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			table, err := Parse(tt.mutate(append([]byte(nil), base...)))
			if tt.wantErr {
				if err == nil {
					t.Fatal("Parse succeeded, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if !strings.Contains(strings.Join(table.Warnings, "\n"), tt.wantWarning) {
				t.Errorf("warnings %q do not mention %q", table.Warnings, tt.wantWarning)
			}
		})
	}
}

func TestParseMalformedError(t *testing.T) {
	_, err := Parse([]byte("not a table at all"))
	if !errors.Is(err, android.ErrMalformed) {
		t.Errorf("err = %v, want ErrMalformed", err)
	}
}

func FuzzParse(f *testing.F) {
	tbl, _ := sampleTable()
	f.Add(tbl.Encode(apkgen.TableOptions{}))
	f.Add(tbl.Encode(apkgen.TableOptions{Sparse: true, Compact: true}))
	f.Add(tbl.Encode(apkgen.TableOptions{Offset16: true, UTF8: true}))
	f.Fuzz(func(t *testing.T, data []byte) {
		table, err := Parse(data)
		if err != nil {
			return
		}
		for id := range table.values {
			_, _ = table.Resolve(android.Value{Type: android.TypeReference, Data: id})
		}
		if len(table.Warnings) > maxWarnings+1 {
			t.Fatalf("%d warnings", len(table.Warnings))
		}
	})
}

func TestForEachStringOrder(t *testing.T) {
	tbl := apkgen.NewTable("com.example.app")
	for i := range 50 {
		tbl.Add("string", fmt.Sprintf("s%02d", i), apkgen.StrValue("same value"))
	}
	table, err := Parse(tbl.Encode(apkgen.TableOptions{}))
	if err != nil {
		t.Fatal(err)
	}
	var ids []uint32
	table.ForEachString(func(id uint32, _, _ string) { ids = append(ids, id) })
	if len(ids) != 50 || !slices.IsSorted(ids) {
		t.Errorf("ForEachString order = %#x, want 50 IDs in order", ids)
	}
}
