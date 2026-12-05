package android

import (
	"fmt"
	"strings"
	"unicode/utf16"
)

const stringPoolUTF8 = 0x100

// StringPool is a decoded ResStringPool.
type StringPool struct {
	strs []string
	// Invalid counts strings whose offset or length pointed outside the
	// pool; they decode as "".
	Invalid int
}

// Len returns the number of strings in the pool.
func (p *StringPool) Len() int {
	if p == nil {
		return 0
	}
	return len(p.strs)
}

// Get returns string i, or "" and false if i is out of range.
func (p *StringPool) Get(i uint32) (string, bool) {
	if p == nil || uint64(i) >= uint64(len(p.strs)) {
		return "", false
	}
	return p.strs[i], true
}

// ParseStringPool decodes a string pool chunk. Individual strings that are
// out of bounds decode as "" and are counted in Invalid, as a damaged
// string should not hide the rest of the document.
func ParseStringPool(c Chunk) (*StringPool, error) {
	if c.Type != ChunkStringPool || c.HeaderSize < 28 {
		return nil, fmt.Errorf("%w: bad string pool header", ErrMalformed)
	}
	d := c.Data
	count := U32(d, 8)
	flags := U32(d, 16)
	stringsStart := U32(d, 20)

	offsetsEnd := uint64(c.HeaderSize) + 4*uint64(count)
	if offsetsEnd > uint64(len(d)) {
		return nil, fmt.Errorf("%w: string pool declares %d strings, too many for its size", ErrMalformed, count)
	}

	p := &StringPool{strs: make([]string, count)}
	utf8 := flags&stringPoolUTF8 != 0
	for i := range int(count) {
		off := uint64(stringsStart) + uint64(U32(d, int(c.HeaderSize)+4*i))
		if off >= uint64(len(d)) {
			p.Invalid++
			continue
		}
		var (
			s  string
			ok bool
		)
		if utf8 {
			s, ok = decodeUTF8(d[off:])
		} else {
			s, ok = decodeUTF16(d[off:])
		}
		if !ok {
			p.Invalid++
		}
		p.strs[i] = s
	}
	return p, nil
}

// decodeUTF16 decodes a length-prefixed UTF-16LE string.
func decodeUTF16(b []byte) (string, bool) {
	n := int(U16(b, 0))
	pos := 2
	if n&0x8000 != 0 {
		n = (n&0x7FFF)<<16 | int(U16(b, 2))
		pos = 4
	}
	if pos+2*n > len(b) {
		return "", false
	}
	units := make([]uint16, n)
	for i := range n {
		units[i] = U16(b, pos+2*i)
	}
	return string(utf16.Decode(units)), true
}

// decodeUTF8 decodes a string with UTF-16 and UTF-8 length prefixes.
// Only the byte length is used.
func decodeUTF8(b []byte) (string, bool) {
	pos := 0
	readLen := func() (int, bool) {
		if pos >= len(b) {
			return 0, false
		}
		n := int(b[pos])
		pos++
		if n&0x80 != 0 {
			if pos >= len(b) {
				return 0, false
			}
			n = (n&0x7F)<<8 | int(b[pos])
			pos++
		}
		return n, true
	}
	if _, ok := readLen(); !ok { // length in UTF-16 units, unused
		return "", false
	}
	n, ok := readLen()
	if !ok || pos+n > len(b) {
		return "", false
	}
	return strings.ToValidUTF8(string(b[pos:pos+n]), "�"), true
}
