package pb

import (
	"errors"
	"testing"
)

func TestReader(t *testing.T) {
	inner := (&Encoder{}).Varint(1, 7)
	msg := (&Encoder{}).
		Varint(1, 300).
		String(2, "hello").
		Message(3, inner).
		Fixed32(4, 0xdeadbeef).
		Encode()

	r := NewReader(msg)
	var f Field
	var got []Field
	for r.Next(&f) {
		got = append(got, f)
	}
	if r.Err() != nil {
		t.Fatal(r.Err())
	}
	if len(got) != 4 {
		t.Fatalf("got %d fields", len(got))
	}
	if got[0].Num != 1 || got[0].Varint != 300 {
		t.Errorf("field 1 = %+v", got[0])
	}
	if got[1].String() != "hello" {
		t.Errorf("field 2 = %q", got[1].String())
	}
	if Uint32Field(got[2].Bytes, 1) != 7 {
		t.Errorf("nested = %d", Uint32Field(got[2].Bytes, 1))
	}
	if got[3].Uint32() != 0xdeadbeef {
		t.Errorf("fixed32 = %#x", got[3].Uint32())
	}
}

func TestReaderMalformed(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
	}{
		{"truncated key", []byte{0x80}},
		{"field zero", []byte{0x00, 0x01}},
		{"truncated varint", []byte{0x08, 0x80}},
		{"length past end", []byte{0x12, 0x05, 'a'}},
		{"huge length", []byte{0x12, 0xff, 0xff, 0xff, 0xff, 0x0f}},
		{"truncated fixed32", []byte{0x25, 0x01}},
		{"truncated fixed64", []byte{0x21, 0x01}},
		{"group", []byte{0x0b}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewReader(tt.in)
			var f Field
			for r.Next(&f) {
			}
			if !errors.Is(r.Err(), ErrMalformed) {
				t.Errorf("err = %v", r.Err())
			}
		})
	}
}

func FuzzReader(f *testing.F) {
	f.Add((&Encoder{}).Varint(1, 1).String(2, "x").Encode())
	f.Fuzz(func(_ *testing.T, b []byte) {
		r := NewReader(b)
		var fl Field
		for r.Next(&fl) {
			if fl.Wire == Bytes {
				_ = Uint32Field(fl.Bytes, 1)
			}
		}
	})
}
