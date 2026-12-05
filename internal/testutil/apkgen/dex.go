package apkgen

import (
	"bytes"
	"crypto/sha1" // #nosec G505 -- the DEX format mandates SHA-1 for its signature field
	"encoding/binary"
	"hash/adler32"
	"slices"
	"unicode/utf16"
)

// DEX map item types used by EncodeDEX.
const (
	dexTypeHeaderItem     = 0x0000
	dexTypeStringIDItem   = 0x0001
	dexTypeTypeIDItem     = 0x0002
	dexTypeClassDefItem   = 0x0006
	dexTypeMapList        = 0x1000
	dexTypeStringDataItem = 0x2002

	dexHeaderSize = 0x70
)

// EncodeDEX builds a minimal, structurally valid DEX file whose string table
// holds the given strings. It has no types, methods or classes: it is meant
// for testing detectors that read the string table only.
//
// Strings are de-duplicated and sorted by UTF-16 code units, as the format
// requires, and encoded as MUTF-8. The checksum and signature are valid.
func EncodeDEX(strs []string) []byte {
	return EncodeDEXClasses(nil, strs)
}

// EncodeDEXClasses is like EncodeDEX but also defines the given classes,
// written as type descriptors ("Lcom/example/Foo;"). The classes have no
// superclass, fields or methods.
func EncodeDEXClasses(classes, strs []string) []byte {
	classes = slices.Clone(classes)
	slices.SortFunc(classes, compareUTF16)
	classes = slices.Compact(classes)
	strs = append(slices.Clone(strs), classes...)
	slices.SortFunc(strs, compareUTF16)
	strs = slices.Compact(strs)

	n := len(strs)
	nc := len(classes)
	stringIDsOff := dexHeaderSize
	typeIDsOff := stringIDsOff + 4*n
	classDefsOff := typeIDsOff + 4*nc
	dataOff := classDefsOff + 32*nc

	var data bytes.Buffer
	offsets := make([]uint32, n)
	for i, s := range strs {
		offsets[i] = uint32(dataOff + data.Len())
		units := utf16.Encode([]rune(s))
		writeULEB128(&data, uint32(len(units)))
		data.Write(encodeMUTF8(s))
		data.WriteByte(0)
	}
	for data.Len()%4 != 0 {
		data.WriteByte(0)
	}

	mapOff := dataOff + data.Len()
	items := [][3]uint32{ // type, size, offset
		{dexTypeHeaderItem, 1, 0},
		{dexTypeStringIDItem, uint32(n), uint32(stringIDsOff)},
		{dexTypeTypeIDItem, uint32(nc), uint32(typeIDsOff)},
		{dexTypeClassDefItem, uint32(nc), uint32(classDefsOff)},
		{dexTypeStringDataItem, uint32(n), uint32(dataOff)},
		{dexTypeMapList, 1, uint32(mapOff)},
	}
	items = slices.DeleteFunc(items, func(it [3]uint32) bool { return it[1] == 0 })
	var mapList bytes.Buffer
	dexLE32(&mapList, uint32(len(items)))
	for _, it := range items {
		dexLE16(&mapList, uint16(it[0]))
		dexLE16(&mapList, 0)
		dexLE32(&mapList, it[1])
		dexLE32(&mapList, it[2])
	}
	fileSize := mapOff + mapList.Len()

	out := make([]byte, 0, fileSize)
	var h bytes.Buffer
	h.WriteString("dex\n035\x00")
	dexLE32(&h, 0)            // checksum, patched below
	h.Write(make([]byte, 20)) // signature, patched below
	dexLE32(&h, uint32(fileSize))
	dexLE32(&h, dexHeaderSize)
	dexLE32(&h, 0x12345678) // endian_tag
	dexLE32(&h, 0)          // link_size
	dexLE32(&h, 0)          // link_off
	dexLE32(&h, uint32(mapOff))
	dexLE32(&h, uint32(n))
	if n > 0 {
		dexLE32(&h, uint32(stringIDsOff))
	} else {
		dexLE32(&h, 0)
	}
	section := func(count, off int) {
		dexLE32(&h, uint32(count))
		if count > 0 {
			dexLE32(&h, uint32(off))
		} else {
			dexLE32(&h, 0)
		}
	}
	section(nc, typeIDsOff)
	section(0, 0) // proto_ids
	section(0, 0) // field_ids
	section(0, 0) // method_ids
	section(nc, classDefsOff)
	dexLE32(&h, uint32(fileSize-dataOff)) // data_size
	dexLE32(&h, uint32(dataOff))          // data_off

	out = append(out, h.Bytes()...)
	for _, o := range offsets {
		out = binary.LittleEndian.AppendUint32(out, o)
	}
	// Classes are sorted like strings, so type_ids (sorted by string index,
	// as required) follow class order.
	for _, c := range classes {
		idx, _ := slices.BinarySearchFunc(strs, c, compareUTF16)
		out = binary.LittleEndian.AppendUint32(out, uint32(idx))
	}
	for i := range classes {
		const noIndex = 0xFFFFFFFF
		for _, v := range []uint32{uint32(i), 1 /* public */, noIndex, 0, noIndex, 0, 0, 0} {
			out = binary.LittleEndian.AppendUint32(out, v)
		}
	}
	out = append(out, data.Bytes()...)
	out = append(out, mapList.Bytes()...)

	sig := sha1.Sum(out[32:]) // #nosec G401 -- mandated by the DEX format
	copy(out[12:32], sig[:])
	binary.LittleEndian.PutUint32(out[8:12], adler32.Checksum(out[12:]))
	return out
}

// compareUTF16 orders strings by UTF-16 code units, as DEX string_ids require.
func compareUTF16(a, b string) int {
	return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}

// encodeMUTF8 encodes s as Modified UTF-8: U+0000 becomes 0xC0 0x80 and
// supplementary characters are written as two 3-byte surrogates.
func encodeMUTF8(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		switch {
		case u != 0 && u < 0x80:
			out = append(out, byte(u))
		case u < 0x800:
			out = append(out, 0xC0|byte(u>>6), 0x80|byte(u&0x3F))
		default:
			out = append(out, 0xE0|byte(u>>12), 0x80|byte((u>>6)&0x3F), 0x80|byte(u&0x3F))
		}
	}
	return out
}

func writeULEB128(w *bytes.Buffer, v uint32) {
	for {
		b := byte(v & 0x7F)
		v >>= 7
		if v == 0 {
			w.WriteByte(b)
			return
		}
		w.WriteByte(b | 0x80)
	}
}

func dexLE16(w *bytes.Buffer, v uint16) { _ = binary.Write(w, binary.LittleEndian, v) }
func dexLE32(w *bytes.Buffer, v uint32) { _ = binary.Write(w, binary.LittleEndian, v) }
