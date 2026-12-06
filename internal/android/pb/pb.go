// Package pb reads the Protocol Buffers wire format, enough to decode the
// compiled resources of Android App Bundles (aapt2's Resources.proto)
// without generated code or a dependency.
//
// Input is untrusted: every length is checked against the remaining data,
// and malformed input returns an error instead of panicking.
package pb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// ErrMalformed is returned for data that is not valid protobuf.
var ErrMalformed = errors.New("pb: malformed protobuf")

// Wire types.
const (
	Varint  = 0
	Fixed64 = 1
	Bytes   = 2
	Fixed32 = 5
)

// Field is one field of a message, as read by Next.
type Field struct {
	Num  int
	Wire int
	// Varint holds the value of varint, fixed32 and fixed64 fields.
	Varint uint64
	// Bytes holds the content of length-delimited fields (strings,
	// bytes and embedded messages). It aliases the input.
	Bytes []byte
}

// Reader iterates over the fields of one message.
type Reader struct {
	b   []byte
	err error
}

// NewReader returns a reader over the encoded message b.
func NewReader(b []byte) *Reader { return &Reader{b: b} }

// Err returns the first error met by Next.
func (r *Reader) Err() error { return r.err }

func (r *Reader) fail(format string, args ...any) bool {
	r.err = fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
	r.b = nil
	return false
}

// Next reads the next field into f. It returns false at the end of the
// message or on error (see Err).
func (r *Reader) Next(f *Field) bool {
	if len(r.b) == 0 || r.err != nil {
		return false
	}
	key, n := binary.Uvarint(r.b)
	if n <= 0 {
		return r.fail("bad field key")
	}
	r.b = r.b[n:]
	num := key >> 3
	if num == 0 || num > math.MaxInt32 {
		return r.fail("bad field number %d", num)
	}
	*f = Field{Num: int(num), Wire: int(key & 7)} // #nosec G115 -- checked above
	switch f.Wire {
	case Varint:
		v, n := binary.Uvarint(r.b)
		if n <= 0 {
			return r.fail("bad varint in field %d", num)
		}
		f.Varint, r.b = v, r.b[n:]
	case Fixed64:
		if len(r.b) < 8 {
			return r.fail("truncated fixed64 in field %d", num)
		}
		f.Varint, r.b = binary.LittleEndian.Uint64(r.b), r.b[8:]
	case Fixed32:
		if len(r.b) < 4 {
			return r.fail("truncated fixed32 in field %d", num)
		}
		f.Varint, r.b = uint64(binary.LittleEndian.Uint32(r.b)), r.b[4:]
	case Bytes:
		l, n := binary.Uvarint(r.b)
		if n <= 0 || l > uint64(len(r.b)-n) {
			return r.fail("bad length in field %d", num)
		}
		f.Bytes, r.b = r.b[n:n+int(l)], r.b[n+int(l):] // #nosec G115 -- l <= len(r.b)
	default:
		// Groups (3, 4) are not used by aapt2.
		return r.fail("unsupported wire type %d in field %d", f.Wire, num)
	}
	return true
}

// String returns the field's bytes as a string.
func (f *Field) String() string { return string(f.Bytes) }

// Uint32 returns the low 32 bits of a varint or fixed field.
func (f *Field) Uint32() uint32 { return uint32(f.Varint) } // #nosec G115 -- protobuf truncates uint32 the same way

// Bool returns a varint field as a boolean.
func (f *Field) Bool() bool { return f.Varint != 0 }

// Message returns a reader over the embedded message held by f.
func (f *Field) Message() *Reader { return NewReader(f.Bytes) }

// Uint32Field returns varint field num of the encoded message b as a
// uint32, e.g. the id of a PackageId { uint32 id = 1; }. It returns 0 if
// the field is absent or the message is malformed.
func Uint32Field(b []byte, num int) uint32 {
	r := NewReader(b)
	var f Field
	var v uint32
	for r.Next(&f) {
		if f.Num == num && f.Wire == Varint {
			v = f.Uint32()
		}
	}
	return v
}
