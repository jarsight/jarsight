package apkgen

import (
	"bytes"
	"cmp"
	"fmt"
	"slices"
	"unicode/utf16"

	"github.com/jarsight/jarsight/internal/android"
)

// ResValue is a simple resource value for a Table.
type ResValue struct {
	kind uint8
	data uint32
	str  string
}

// StrValue returns a string resource value.
func StrValue(s string) ResValue { return ResValue{kind: android.TypeString, str: s} }

// BoolValue returns a boolean resource value.
func BoolValue(b bool) ResValue {
	if b {
		return ResValue{kind: android.TypeIntBool, data: 0xFFFFFFFF}
	}
	return ResValue{kind: android.TypeIntBool}
}

// IntValue returns an integer resource value.
func IntValue(n int32) ResValue { return ResValue{kind: android.TypeIntDec, data: uint32(n)} }

// RefValue returns a reference to another resource.
func RefValue(id uint32) ResValue { return ResValue{kind: android.TypeReference, data: id} }

type resEntry struct {
	name   string
	values map[string]ResValue // by locale; "" is the default configuration
}

type resType struct {
	name    string
	entries []*resEntry
}

// Table builds a resources.arsc file with a single package (ID 0x7f) and
// simple (non-bag) values. Resource IDs are assigned in insertion order:
// types from 1, entries from 0.
type Table struct {
	pkgName string
	types   []*resType
}

// TableOptions tweaks the binary output of a Table.
type TableOptions struct {
	// Sparse writes type chunks with FLAG_SPARSE (index/offset pairs).
	Sparse bool
	// UTF8 writes the string pools in UTF-8.
	UTF8 bool
	// Offset16 writes 16-bit entry offsets (FLAG_OFFSET16, Android 14+).
	Offset16 bool
	// Compact writes 8-byte compact entries (FLAG_COMPACT, Android 14+).
	Compact bool
}

// NewTable returns an empty resource table for the given package name.
func NewTable(pkgName string) *Table {
	return &Table{pkgName: pkgName}
}

// Set sets the value of the resource typ/name for a locale ("" for the
// default configuration) and returns its resource ID.
func (t *Table) Set(typ, name, locale string, v ResValue) uint32 {
	ti := slices.IndexFunc(t.types, func(r *resType) bool { return r.name == typ })
	if ti < 0 {
		t.types = append(t.types, &resType{name: typ})
		ti = len(t.types) - 1
	}
	rt := t.types[ti]
	ei := slices.IndexFunc(rt.entries, func(e *resEntry) bool { return e.name == name })
	if ei < 0 {
		rt.entries = append(rt.entries, &resEntry{name: name, values: map[string]ResValue{}})
		ei = len(rt.entries) - 1
	}
	rt.entries[ei].values[locale] = v
	return 0x7f<<24 | uint32(ti+1)<<16 | uint32(ei)
}

// Add sets the default-configuration value of typ/name and returns its ID.
func (t *Table) Add(typ, name string, v ResValue) uint32 {
	return t.Set(typ, name, "", v)
}

// Encode returns the resources.arsc bytes.
func (t *Table) Encode(opts TableOptions) []byte {
	var globalStrs []string
	strIndex := map[string]uint32{}
	var keyStrs []string
	keyIndex := map[string]uint32{}
	intern := func(list *[]string, idx map[string]uint32, s string) uint32 {
		if i, ok := idx[s]; ok {
			return i
		}
		idx[s] = uint32(len(*list))
		*list = append(*list, s)
		return idx[s]
	}

	var typeNames []string
	var typeChunks bytes.Buffer
	for ti, rt := range t.types {
		typeNames = append(typeNames, rt.name)
		typeID := uint8(ti + 1)

		// typeSpec chunk
		writeChunkHeader(&typeChunks, android.ChunkTableTypeSpec, 16, 16+4*len(rt.entries))
		typeChunks.WriteByte(typeID)
		typeChunks.WriteByte(0)
		le16(&typeChunks, 0)
		le32(&typeChunks, uint32(len(rt.entries)))
		for range rt.entries {
			le32(&typeChunks, 0)
		}

		// One type chunk per configuration, default first.
		locales := map[string]bool{}
		for _, e := range rt.entries {
			for l := range e.values {
				locales[l] = true
			}
		}
		sorted := make([]string, 0, len(locales))
		for l := range locales {
			sorted = append(sorted, l)
		}
		slices.SortFunc(sorted, cmp.Compare[string])

		for _, locale := range sorted {
			var entries bytes.Buffer
			type present struct {
				idx    int
				offset uint32
			}
			var list []present
			for ei, e := range rt.entries {
				v, ok := e.values[locale]
				if !ok {
					continue
				}
				list = append(list, present{ei, uint32(entries.Len())})
				key := intern(&keyStrs, keyIndex, e.name)
				data := v.data
				if v.kind == android.TypeString {
					data = intern(&globalStrs, strIndex, v.str)
				}
				if opts.Compact {
					le16(&entries, uint16(key))
					le16(&entries, 0x0008|uint16(v.kind)<<8) // FLAG_COMPACT, type in high byte
					le32(&entries, data)
					continue
				}
				le16(&entries, 8) // entry size
				le16(&entries, 0) // flags
				le32(&entries, key)
				writeResValue(&entries, v.kind, data)
			}

			const configSize = 64
			const headerSize = 8 + 4 + 4 + 4 + configSize
			var offsets bytes.Buffer
			entryCount := len(rt.entries)
			var flags uint8
			switch {
			case opts.Sparse:
				flags = 0x01
				entryCount = len(list)
				for _, p := range list {
					le16(&offsets, uint16(p.idx))
					le16(&offsets, uint16(p.offset/4))
				}
			case opts.Offset16:
				flags = 0x02
				byIdx := map[int]uint32{}
				for _, p := range list {
					byIdx[p.idx] = p.offset
				}
				for ei := range rt.entries {
					if off, ok := byIdx[ei]; ok {
						le16(&offsets, uint16(off/4))
					} else {
						le16(&offsets, 0xFFFF)
					}
				}
				for offsets.Len()%4 != 0 {
					offsets.WriteByte(0)
				}
			default:
				byIdx := map[int]uint32{}
				for _, p := range list {
					byIdx[p.idx] = p.offset
				}
				for ei := range rt.entries {
					if off, ok := byIdx[ei]; ok {
						le32(&offsets, off)
					} else {
						le32(&offsets, android.NoIndex)
					}
				}
			}
			entriesStart := headerSize + offsets.Len()
			writeChunkHeader(&typeChunks, android.ChunkTableType, headerSize, entriesStart+entries.Len())
			typeChunks.WriteByte(typeID)
			typeChunks.WriteByte(flags)
			le16(&typeChunks, 0)
			le32(&typeChunks, uint32(entryCount))
			le32(&typeChunks, uint32(entriesStart))
			config := make([]byte, configSize)
			config[0] = configSize
			if locale != "" {
				if len(locale) != 2 {
					panic(fmt.Sprintf("apkgen: locale %q must be a 2-letter language code", locale))
				}
				copy(config[8:10], locale)
			}
			typeChunks.Write(config)
			typeChunks.Write(offsets.Bytes())
			typeChunks.Write(entries.Bytes())
		}
	}

	typePool := EncodeStringPool(typeNames, opts.UTF8)
	keyPool := EncodeStringPool(keyStrs, opts.UTF8)

	const pkgHeaderSize = 288
	var pkg bytes.Buffer
	pkgSize := pkgHeaderSize + len(typePool) + len(keyPool) + typeChunks.Len()
	writeChunkHeader(&pkg, android.ChunkTablePackage, pkgHeaderSize, pkgSize)
	le32(&pkg, 0x7f)
	name := make([]uint16, 128)
	copy(name[:127], utf16.Encode([]rune(t.pkgName)))
	for _, u := range name {
		le16(&pkg, u)
	}
	le32(&pkg, pkgHeaderSize)                       // typeStrings
	le32(&pkg, uint32(len(typeNames)))              // lastPublicType
	le32(&pkg, uint32(pkgHeaderSize+len(typePool))) // keyStrings
	le32(&pkg, uint32(len(keyStrs)))                // lastPublicKey
	le32(&pkg, 0)                                   // typeIdOffset
	pkg.Write(typePool)
	pkg.Write(keyPool)
	pkg.Write(typeChunks.Bytes())

	globalPool := EncodeStringPool(globalStrs, opts.UTF8)
	var out bytes.Buffer
	writeChunkHeader(&out, android.ChunkTable, 12, 12+len(globalPool)+pkg.Len())
	le32(&out, 1) // packageCount
	out.Write(globalPool)
	out.Write(pkg.Bytes())
	return out.Bytes()
}
