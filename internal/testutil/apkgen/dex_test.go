package apkgen

import (
	"bytes"
	"crypto/sha1" // #nosec G505 -- DEX signature
	"encoding/binary"
	"hash/adler32"
	"slices"
	"testing"
)

// readDEXStrings decodes the string table of a DEX file. Only ASCII and
// 2-byte MUTF-8 sequences are expected in these tests; raw bytes are
// returned to check the encoding exactly.
func readDEXStrings(t *testing.T, b []byte) [][]byte {
	t.Helper()
	le32 := func(off int) int { return int(binary.LittleEndian.Uint32(b[off:])) }
	n, off := le32(0x38), le32(0x3C)
	var out [][]byte
	for i := range n {
		p := le32(off + 4*i)
		for b[p]&0x80 != 0 { // skip ULEB128 length
			p++
		}
		p++
		end := bytes.IndexByte(b[p:], 0)
		out = append(out, b[p:p+end])
	}
	return out
}

func TestEncodeDEX(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string // decoded, in table order
	}{
		{"empty", nil, nil},
		{"sorted and deduplicated", []string{"okhttp/4.12.0", "Lcom/a;", "okhttp/4.12.0", "AWS"}, []string{"AWS", "Lcom/a;", "okhttp/4.12.0"}},
		{"single", []string{"https://example.firebaseio.com"}, []string{"https://example.firebaseio.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := EncodeDEX(tt.in)

			if !bytes.HasPrefix(b, []byte("dex\n035\x00")) {
				t.Fatalf("bad magic %q", b[:8])
			}
			le32 := func(off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }
			if int(le32(0x20)) != len(b) {
				t.Errorf("file_size = %d, want %d", le32(0x20), len(b))
			}
			if le32(0x24) != dexHeaderSize || le32(0x28) != 0x12345678 {
				t.Errorf("bad header_size/endian_tag")
			}
			if got := adler32.Checksum(b[12:]); got != le32(8) {
				t.Errorf("checksum = %#x, want %#x", le32(8), got)
			}
			if sig := sha1.Sum(b[32:]); !bytes.Equal(sig[:], b[12:32]) { // #nosec G401
				t.Error("bad SHA-1 signature")
			}
			mapOff := int(le32(0x34))
			if mapOff%4 != 0 || mapOff >= len(b) {
				t.Errorf("bad map_off %d", mapOff)
			}

			var got []string
			for _, s := range readDEXStrings(t, b) {
				got = append(got, string(s))
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("strings = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEncodeMUTF8(t *testing.T) {
	tests := []struct {
		in   string
		want []byte
	}{
		{"abc", []byte("abc")},
		{"\x00", []byte{0xC0, 0x80}},
		{"ñ", []byte{0xC3, 0xB1}},
		{"日", []byte{0xE6, 0x97, 0xA5}},
		{"😀", []byte{0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80}}, // surrogate pair D83D DE00
	}
	for _, tt := range tests {
		if got := encodeMUTF8(tt.in); !bytes.Equal(got, tt.want) {
			t.Errorf("encodeMUTF8(%q) = % X, want % X", tt.in, got, tt.want)
		}
	}
}

func TestCompareUTF16(t *testing.T) {
	// U+FF61 sorts before U+1F600 in UTF-8/rune order but after it in
	// UTF-16, where U+1F600 is the surrogate pair D83D DE00.
	if compareUTF16("\U0001F600", "｡") >= 0 {
		t.Error("supplementary character should sort before U+FF61 in UTF-16 order")
	}
}
