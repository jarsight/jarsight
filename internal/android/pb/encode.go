package pb

import "encoding/binary"

// Encoder builds a protobuf message. It is used to generate synthetic
// app bundles in tests.
type Encoder struct {
	b []byte
}

func (e *Encoder) key(num, wire int) {
	e.b = binary.AppendUvarint(e.b, uint64(num)<<3|uint64(wire)) // #nosec G115 -- field numbers are small and positive
}

// Varint appends a varint field.
func (e *Encoder) Varint(num int, v uint64) *Encoder {
	e.key(num, Varint)
	e.b = binary.AppendUvarint(e.b, v)
	return e
}

// Bytes appends a length-delimited field.
func (e *Encoder) Bytes(num int, b []byte) *Encoder {
	e.key(num, Bytes)
	e.b = binary.AppendUvarint(e.b, uint64(len(b)))
	e.b = append(e.b, b...)
	return e
}

// String appends a string field.
func (e *Encoder) String(num int, s string) *Encoder { return e.Bytes(num, []byte(s)) }

// Message appends an embedded message field.
func (e *Encoder) Message(num int, m *Encoder) *Encoder { return e.Bytes(num, m.Encode()) }

// Fixed32 appends a fixed32 field (e.g. a float).
func (e *Encoder) Fixed32(num int, v uint32) *Encoder {
	e.key(num, Fixed32)
	e.b = binary.LittleEndian.AppendUint32(e.b, v)
	return e
}

// Encode returns the encoded message.
func (e *Encoder) Encode() []byte { return e.b }
