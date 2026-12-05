// Package dex reads the string table and class list of Android DEX files.
package dex

import (
	"bytes"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/jarsight/jarsight/internal/android"
)

const headerSize = 0x70

// Strings calls fn with the raw MUTF-8 bytes of every string in the DEX
// string table, in table order, until fn returns false. The slice is only
// valid during the call; decode it with DecodeMUTF8 if needed.
//
// Strings whose offsets are out of bounds are skipped and counted in the
// returned number of damaged strings. An error is returned only if the
// header itself is unusable.
func Strings(data []byte, fn func(raw []byte) bool) (damaged int, err error) {
	if err := checkHeader(data); err != nil {
		return 0, err
	}
	n, ids, err := table(data, 0x38, 4, "string")
	if err != nil {
		return 0, err
	}
	for i := range n {
		off := uint64(android.U32(data, ids+4*i))
		if off >= uint64(len(data)) {
			damaged++
			continue
		}
		raw, ok := stringData(data[off:])
		if !ok {
			damaged++
			continue
		}
		if !fn(raw) {
			break
		}
	}
	return damaged, nil
}

// Classes calls fn with the type descriptor (e.g. "Lcom/example/Foo;", raw
// MUTF-8) of every class defined in the DEX file, in class_defs order,
// until fn returns false. Classes that are only referenced, not defined,
// are not reported. Entries with out-of-range indexes are skipped and
// counted in damaged.
func Classes(data []byte, fn func(descriptor []byte) bool) (damaged int, err error) {
	if err := checkHeader(data); err != nil {
		return 0, err
	}
	nStr, strIDs, err := table(data, 0x38, 4, "string")
	if err != nil {
		return 0, err
	}
	nTypes, typeIDs, err := table(data, 0x40, 4, "type")
	if err != nil {
		return 0, err
	}
	nClasses, classDefs, err := table(data, 0x60, 32, "class")
	if err != nil {
		return 0, err
	}
	for i := range nClasses {
		typeIdx := int(android.U32(data, classDefs+32*i)) // #nosec G115 -- compared below
		if typeIdx < 0 || typeIdx >= nTypes {
			damaged++
			continue
		}
		strIdx := int(android.U32(data, typeIDs+4*typeIdx)) // #nosec G115 -- compared below
		if strIdx < 0 || strIdx >= nStr {
			damaged++
			continue
		}
		off := uint64(android.U32(data, strIDs+4*strIdx))
		if off >= uint64(len(data)) {
			damaged++
			continue
		}
		raw, ok := stringData(data[off:])
		if !ok {
			damaged++
			continue
		}
		if !fn(raw) {
			break
		}
	}
	return damaged, nil
}

func checkHeader(data []byte) error {
	if len(data) < headerSize || !bytes.HasPrefix(data, []byte("dex\n")) || data[7] != 0 {
		return fmt.Errorf("%w: not a DEX file", android.ErrMalformed)
	}
	if android.U32(data, 0x28) != 0x12345678 {
		return fmt.Errorf("%w: unsupported DEX endianness", android.ErrMalformed)
	}
	return nil
}

// table reads the size and offset of an ID table whose header fields start
// at hdr, and checks that itemSize*size bytes fit in data.
func table(data []byte, hdr, itemSize int, what string) (n, off int, err error) {
	count := uint64(android.U32(data, hdr))
	start := uint64(android.U32(data, hdr+4))
	if count == 0 {
		return 0, 0, nil
	}
	if start+uint64(itemSize)*count > uint64(len(data)) { // #nosec G115 -- itemSize is 4 or 32
		return 0, 0, fmt.Errorf("%w: %s table out of bounds", android.ErrMalformed, what)
	}
	// Both values are bounded by len(data) after the check above.
	return int(count), int(start), nil // #nosec G115
}

// stringData skips the ULEB128 UTF-16 length and returns the bytes up to
// the terminating NUL.
func stringData(b []byte) ([]byte, bool) {
	i := 0
	for ; i < 5 && i < len(b); i++ {
		if b[i]&0x80 == 0 {
			break
		}
	}
	i++
	if i > len(b) || i > 5 {
		return nil, false
	}
	end := bytes.IndexByte(b[i:], 0)
	if end < 0 {
		return nil, false
	}
	return b[i : i+end], true
}

// DecodeMUTF8 decodes Modified UTF-8 (NUL as C0 80, supplementary
// characters as surrogate pairs). Invalid sequences become U+FFFD.
func DecodeMUTF8(b []byte) string {
	ascii := true
	for _, c := range b {
		if c >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return string(b)
	}
	units := make([]uint16, 0, len(b))
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case c < 0x80:
			units = append(units, uint16(c))
			i++
		case c&0xE0 == 0xC0 && i+1 < len(b) && b[i+1]&0xC0 == 0x80:
			units = append(units, uint16(c&0x1F)<<6|uint16(b[i+1]&0x3F))
			i += 2
		case c&0xF0 == 0xE0 && i+2 < len(b) && b[i+1]&0xC0 == 0x80 && b[i+2]&0xC0 == 0x80:
			units = append(units, uint16(c&0x0F)<<12|uint16(b[i+1]&0x3F)<<6|uint16(b[i+2]&0x3F))
			i += 3
		default:
			units = append(units, utf8.RuneError)
			i++
		}
	}
	return strings.ToValidUTF8(string(utf16.Decode(units)), "�")
}
