package android

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrMalformed is returned for structurally invalid binary resources.
var ErrMalformed = errors.New("malformed binary resource")

// ChunkHeader is the header shared by every chunk (ResChunk_header).
type ChunkHeader struct {
	Type       uint16
	HeaderSize uint16
	Size       uint32
}

// Chunk is a chunk located inside a buffer. Data spans the whole chunk,
// header included.
type Chunk struct {
	ChunkHeader
	Offset int
	Data   []byte
}

// Body returns the bytes after the chunk header.
func (c Chunk) Body() []byte {
	return c.Data[c.HeaderSize:]
}

// ReadChunk reads the chunk at off in buf and checks that its declared
// sizes are consistent and inside buf.
func ReadChunk(buf []byte, off int) (Chunk, error) {
	if off < 0 || off+8 > len(buf) {
		return Chunk{}, fmt.Errorf("%w: chunk header at %d out of bounds", ErrMalformed, off)
	}
	h := ChunkHeader{
		Type:       binary.LittleEndian.Uint16(buf[off:]),
		HeaderSize: binary.LittleEndian.Uint16(buf[off+2:]),
		Size:       binary.LittleEndian.Uint32(buf[off+4:]),
	}
	switch {
	case h.HeaderSize < 8:
		return Chunk{}, fmt.Errorf("%w: chunk type %#04x at %d has header size %d", ErrMalformed, h.Type, off, h.HeaderSize)
	case uint32(h.HeaderSize) > h.Size:
		return Chunk{}, fmt.Errorf("%w: chunk type %#04x at %d has header size %d > size %d", ErrMalformed, h.Type, off, h.HeaderSize, h.Size)
	case uint64(off)+uint64(h.Size) > uint64(len(buf)):
		return Chunk{}, fmt.Errorf("%w: chunk type %#04x at %d has size %d past end of data", ErrMalformed, h.Type, off, h.Size)
	}
	return Chunk{ChunkHeader: h, Offset: off, Data: buf[off : off+int(h.Size)]}, nil
}

// Children iterates over the chunks packed one after another in buf,
// calling fn for each. It stops at the first malformed chunk.
func Children(buf []byte, fn func(Chunk) error) error {
	for off := 0; off < len(buf); {
		if len(buf)-off < 8 {
			// Trailing padding shorter than a header is tolerated.
			return nil
		}
		c, err := ReadChunk(buf, off)
		if err != nil {
			return err
		}
		if err := fn(c); err != nil {
			return err
		}
		off += int(c.Size)
	}
	return nil
}

// U16 reads a little-endian uint16 at off, or 0 if out of bounds.
func U16(b []byte, off int) uint16 {
	if off < 0 || off+2 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint16(b[off:])
}

// U32 reads a little-endian uint32 at off, or 0 if out of bounds.
func U32(b []byte, off int) uint32 {
	if off < 0 || off+4 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint32(b[off:])
}
