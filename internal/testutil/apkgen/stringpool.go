package apkgen

import (
	"bytes"
	"unicode/utf16"
)

// EncodeStringPool encodes a ResStringPool chunk holding strs, in UTF-8 or
// UTF-16 as aapt2 does.
func EncodeStringPool(strs []string, utf8 bool) []byte {
	var data bytes.Buffer
	offsets := make([]uint32, len(strs))
	for i, s := range strs {
		offsets[i] = uint32(data.Len())
		units := utf16.Encode([]rune(s))
		if utf8 {
			writeUTF8Len(&data, len(units))
			writeUTF8Len(&data, len(s))
			data.WriteString(s)
			data.WriteByte(0)
			continue
		}
		if len(units) > 0x7FFF {
			le16(&data, uint16(len(units)>>16)|0x8000)
		}
		le16(&data, uint16(len(units)))
		for _, u := range units {
			le16(&data, u)
		}
		le16(&data, 0)
	}
	for data.Len()%4 != 0 {
		data.WriteByte(0)
	}

	const headerSize = 28
	stringsStart := headerSize + 4*len(strs)
	var flags uint32
	if utf8 {
		flags = 0x100
	}
	var out bytes.Buffer
	writeChunkHeader(&out, chunkStringPool, headerSize, stringsStart+data.Len())
	le32(&out, uint32(len(strs))) // stringCount
	le32(&out, 0)                 // styleCount
	le32(&out, flags)
	le32(&out, uint32(stringsStart))
	le32(&out, 0) // stylesStart
	for _, o := range offsets {
		le32(&out, o)
	}
	out.Write(data.Bytes())
	return out.Bytes()
}

// writeUTF8Len writes a UTF-8 pool length: one byte, or two with the high
// bit set for lengths above 0x7F.
func writeUTF8Len(w *bytes.Buffer, n int) {
	if n > 0x7FFF {
		panic("apkgen: UTF-8 string pools cannot hold strings longer than 0x7FFF")
	}
	if n > 0x7F {
		w.WriteByte(byte(n>>8) | 0x80)
	}
	w.WriteByte(byte(n))
}
