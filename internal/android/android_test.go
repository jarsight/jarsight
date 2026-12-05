package android_test

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/android"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

func TestParseStringPool(t *testing.T) {
	for _, utf8 := range []bool{false, true} {
		// Long enough for the 2-unit UTF-16 length (> 0x7FFF) or the
		// 2-byte UTF-8 length (> 0x7F; UTF-8 pools max out at 0x7FFF).
		long := strings.Repeat("x", 40000)
		if utf8 {
			long = strings.Repeat("x", 20000)
		}
		strs := []string{"", "manifest", "ñandú 日本 😀", long}
		c, err := android.ReadChunk(apkgen.EncodeStringPool(strs, utf8), 0)
		if err != nil {
			t.Fatal(err)
		}
		p, err := android.ParseStringPool(c)
		if err != nil {
			t.Fatalf("utf8=%v: %v", utf8, err)
		}
		if p.Len() != len(strs) || p.Invalid != 0 {
			t.Fatalf("utf8=%v: len=%d invalid=%d", utf8, p.Len(), p.Invalid)
		}
		for i, want := range strs {
			if got, ok := p.Get(uint32(i)); !ok || got != want {
				t.Errorf("utf8=%v: string %d = %.20q, want %.20q", utf8, i, got, want)
			}
		}
		if _, ok := p.Get(uint32(len(strs))); ok {
			t.Error("Get past the end succeeded")
		}
		if _, ok := p.Get(android.NoIndex); ok {
			t.Error("Get(NoIndex) succeeded")
		}
	}
}

func TestParseStringPoolDamaged(t *testing.T) {
	base := apkgen.EncodeStringPool([]string{"good", "bad"}, false)
	tests := []struct {
		name        string
		mutate      func([]byte)
		wantErr     bool
		wantInvalid int
	}{
		{"intact", func([]byte) {}, false, 0},
		{"offset out of bounds", func(b []byte) { binary.LittleEndian.PutUint32(b[28+4:], 0xFFFF) }, false, 1},
		{"length past end", func(b []byte) {
			off := int(binary.LittleEndian.Uint32(b[20:])) + int(binary.LittleEndian.Uint32(b[28+4:]))
			binary.LittleEndian.PutUint16(b[off:], 0x7000)
		}, false, 1},
		{"too many strings", func(b []byte) { binary.LittleEndian.PutUint32(b[8:], 1<<30) }, true, 0},
		{"wrong chunk type", func(b []byte) { binary.LittleEndian.PutUint16(b[0:], 0x0003) }, true, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := append([]byte(nil), base...)
			tt.mutate(b)
			c, err := android.ReadChunk(b, 0)
			if err != nil {
				t.Fatal(err)
			}
			p, err := android.ParseStringPool(c)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil {
				if p.Invalid != tt.wantInvalid {
					t.Errorf("Invalid = %d, want %d", p.Invalid, tt.wantInvalid)
				}
				if s, _ := p.Get(0); s != "good" {
					t.Errorf("intact string damaged: %q", s)
				}
			}
		})
	}
}

func TestReadChunk(t *testing.T) {
	chunk := func(typ, hdr uint16, size uint32, total int) []byte {
		b := make([]byte, total)
		binary.LittleEndian.PutUint16(b, typ)
		binary.LittleEndian.PutUint16(b[2:], hdr)
		binary.LittleEndian.PutUint32(b[4:], size)
		return b
	}
	tests := []struct {
		name    string
		buf     []byte
		off     int
		wantErr bool
	}{
		{"valid", chunk(1, 8, 16, 16), 0, false},
		{"short buffer", []byte{1, 0, 8}, 0, true},
		{"negative offset", chunk(1, 8, 16, 16), -1, true},
		{"header size below 8", chunk(1, 4, 16, 16), 0, true},
		{"header larger than chunk", chunk(1, 32, 16, 32), 0, true},
		{"size past end", chunk(1, 8, 64, 16), 0, true},
		{"huge size", chunk(1, 8, 0xFFFFFFFF, 16), 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := android.ReadChunk(tt.buf, tt.off)
			if (err != nil) != tt.wantErr {
				t.Errorf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && !errors.Is(err, android.ErrMalformed) {
				t.Errorf("error %v does not wrap ErrMalformed", err)
			}
		})
	}
}

func TestAttrIDsUnique(t *testing.T) {
	seen := map[uint32]string{}
	for name, id := range android.AttrIDs {
		if other, dup := seen[id]; dup {
			t.Errorf("ID %#x shared by %s and %s", id, name, other)
		}
		seen[id] = name
		if id>>16 != 0x0101 {
			t.Errorf("%s: %#x is not a framework attribute ID", name, id)
		}
	}
}
