package dex

import (
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/jarsight/jarsight/internal/android"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

func collect(t *testing.T, data []byte) ([]string, int) {
	t.Helper()
	var out []string
	damaged, err := Strings(data, func(raw []byte) bool {
		out = append(out, DecodeMUTF8(raw))
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	return out, damaged
}

func TestStrings(t *testing.T) {
	in := []string{"okhttp/4.12.0", "Lcom/example/Main;", "ñandú", "日本", "😀", "nul\x00inside", ""}
	got, damaged := collect(t, apkgen.EncodeDEX(in))
	want := slices.Clone(in)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) || damaged != 0 {
		t.Errorf("strings = %q (damaged %d), want %q", got, damaged, want)
	}
}

func TestStringsStop(t *testing.T) {
	n := 0
	_, err := Strings(apkgen.EncodeDEX([]string{"a", "b", "c"}), func([]byte) bool { n++; return n < 2 })
	if err != nil || n != 2 {
		t.Errorf("n = %d, err = %v", n, err)
	}
}

func TestStringsErrors(t *testing.T) {
	valid := apkgen.EncodeDEX([]string{"one", "two"})
	mutate := func(f func([]byte)) []byte {
		b := slices.Clone(valid)
		f(b)
		return b
	}
	tests := []struct {
		name        string
		data        []byte
		wantErr     bool
		wantDamaged int
	}{
		{"too short", valid[:0x20], true, 0},
		{"bad magic", mutate(func(b []byte) { b[0] = 'X' }), true, 0},
		{"big endian", mutate(func(b []byte) { binary.LittleEndian.PutUint32(b[0x28:], 0x78563412) }), true, 0},
		{"table out of bounds", mutate(func(b []byte) { binary.LittleEndian.PutUint32(b[0x38:], 1<<28) }), true, 0},
		{"string offset out of bounds", mutate(func(b []byte) { binary.LittleEndian.PutUint32(b[0x70:], 1<<30) }), false, 1},
		{"unterminated string", mutate(func(b []byte) {
			off := binary.LittleEndian.Uint32(b[0x74:])
			for i := int(off); i < len(b); i++ {
				b[i] = 'x'
			}
		}), false, 1},
		{"other versions accepted", mutate(func(b []byte) { copy(b[4:7], "039") }), false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			damaged, err := Strings(tt.data, func([]byte) bool { return true })
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && !errors.Is(err, android.ErrMalformed) {
				t.Errorf("err %v does not wrap ErrMalformed", err)
			}
			if damaged != tt.wantDamaged {
				t.Errorf("damaged = %d, want %d", damaged, tt.wantDamaged)
			}
		})
	}
}

func TestDecodeMUTF8(t *testing.T) {
	tests := []struct {
		in   []byte
		want string
	}{
		{[]byte("plain"), "plain"},
		{[]byte{0xC0, 0x80}, "\x00"},
		{[]byte{0xC3, 0xB1}, "ñ"},
		{[]byte{0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80}, "😀"},
		{[]byte{0xFF, 'a'}, "�a"},
		{[]byte{0xED, 0xA0, 0xBD}, "�"}, // lone surrogate
	}
	for _, tt := range tests {
		if got := DecodeMUTF8(tt.in); got != tt.want {
			t.Errorf("DecodeMUTF8(% X) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func FuzzStrings(f *testing.F) {
	f.Add(apkgen.EncodeDEX([]string{"okhttp/4.12.0", "ñ"}))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = Strings(data, func(raw []byte) bool {
			_ = DecodeMUTF8(raw)
			return true
		})
	})
}

func classes(t *testing.T, data []byte) ([]string, int) {
	t.Helper()
	var out []string
	damaged, err := Classes(data, func(raw []byte) bool {
		out = append(out, DecodeMUTF8(raw))
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	return out, damaged
}

func TestClasses(t *testing.T) {
	defined := []string{"Lcom/b/B;", "La/A;", "Lcom/b/B$Inner;"}
	data := apkgen.EncodeDEXClasses(defined, []string{"Lcom/referenced/Only;", "hello"})

	got, damaged := classes(t, data)
	want := []string{"La/A;", "Lcom/b/B$Inner;", "Lcom/b/B;"}
	if !slices.Equal(got, want) || damaged != 0 {
		t.Errorf("Classes = %q (damaged %d), want %q", got, damaged, want)
	}
	// The string table still holds every string, defined or not.
	strs, _ := collect(t, data)
	if !slices.Contains(strs, "Lcom/referenced/Only;") || !slices.Contains(strs, "La/A;") {
		t.Errorf("strings = %q", strs)
	}

	if got, _ := classes(t, apkgen.EncodeDEX([]string{"La/A;"})); len(got) != 0 {
		t.Errorf("DEX without class_defs: %q", got)
	}
}

func TestClassesDamaged(t *testing.T) {
	base := apkgen.EncodeDEXClasses([]string{"La/A;", "Lb/B;"}, nil)
	classDefs := int(binary.LittleEndian.Uint32(base[0x64:]))
	typeIDs := int(binary.LittleEndian.Uint32(base[0x44:]))
	tests := []struct {
		name        string
		patch       func(d []byte)
		wantClasses int
		wantDamaged int
		wantErr     bool
	}{
		{"intact", func([]byte) {}, 2, 0, false},
		{"type index out of range", func(d []byte) { binary.LittleEndian.PutUint32(d[classDefs:], 99) }, 1, 1, false},
		{"string index out of range", func(d []byte) { binary.LittleEndian.PutUint32(d[typeIDs+4:], 99) }, 1, 1, false},
		{"class table out of bounds", func(d []byte) { binary.LittleEndian.PutUint32(d[0x60:], 1<<20) }, 0, 0, true},
		{"type table out of bounds", func(d []byte) { binary.LittleEndian.PutUint32(d[0x44:], 0xFFFFFFF0) }, 0, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := slices.Clone(base)
			tt.patch(d)
			n := 0
			damaged, err := Classes(d, func([]byte) bool { n++; return true })
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v", err)
			}
			if err != nil && !errors.Is(err, android.ErrMalformed) {
				t.Errorf("err = %v, want ErrMalformed", err)
			}
			if n != tt.wantClasses || damaged != tt.wantDamaged {
				t.Errorf("classes %d damaged %d, want %d/%d", n, damaged, tt.wantClasses, tt.wantDamaged)
			}
		})
	}
}

func FuzzClasses(f *testing.F) {
	f.Add(apkgen.EncodeDEXClasses([]string{"La/A;", "Lcom/b/B;"}, []string{"x"}))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = Classes(data, func(raw []byte) bool {
			_ = DecodeMUTF8(raw)
			return true
		})
	})
}
