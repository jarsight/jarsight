// Package arsc reads the simple values of a compiled resource table
// (resources.arsc).
//
// It is not a full resource resolver: it keeps one value per resource ID,
// preferring the default configuration, and skips complex values (styles,
// arrays, plurals). That is enough to follow the references found in the
// manifest, such as android:networkSecurityConfig="@xml/..." or
// android:debuggable="@bool/...".
package arsc

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/jarsight/jarsight/internal/android"
)

// Entry and type chunk flags (ResTable_entry / ResTable_type).
const (
	entryFlagComplex = 0x0001
	entryFlagCompact = 0x0008

	typeFlagSparse   = 0x01
	typeFlagOffset16 = 0x02

	noEntry16 = 0xFFFF
)

// maxWarnings caps the number of warnings recorded for one table.
const maxWarnings = 50

// maxRefDepth bounds reference chains followed by Resolve.
const maxRefDepth = 8

type value struct {
	v         android.Value
	isDefault bool
}

// Table holds the simple values of a resource table.
type Table struct {
	values map[uint32]value
	names  map[uint32]string
	// Warnings lists anomalies that did not stop the parse.
	Warnings []string
}

// Parse decodes a resources.arsc file.
func Parse(data []byte) (*Table, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("%w: %d bytes is too short for a resource table", android.ErrMalformed, len(data))
	}
	t := &Table{values: map[uint32]value{}, names: map[uint32]string{}}

	typ := android.U16(data, 0)
	hdrSize := int(android.U16(data, 2))
	size := uint64(android.U32(data, 4))
	if typ != android.ChunkTable {
		t.warn("unexpected file chunk type %#04x (want %#04x)", typ, android.ChunkTable)
	}
	if hdrSize < 12 || hdrSize > len(data) {
		return nil, fmt.Errorf("%w: invalid table header size %d", android.ErrMalformed, hdrSize)
	}
	if size != uint64(len(data)) {
		t.warn("declared size %d differs from actual size %d", size, len(data))
		if size > uint64(len(data)) || size < uint64(hdrSize) {
			size = uint64(len(data))
		}
	}

	var global *android.StringPool
	packages := 0
	err := android.Children(data[hdrSize:size], func(c android.Chunk) error {
		switch c.Type {
		case android.ChunkStringPool:
			if global != nil {
				t.warn("extra global string pool ignored")
				return nil
			}
			pool, err := android.ParseStringPool(c)
			if err != nil {
				return err
			}
			if pool.Invalid > 0 {
				t.warn("%d damaged strings in the global string pool", pool.Invalid)
			}
			global = pool
		case android.ChunkTablePackage:
			packages++
			return t.parsePackage(c, global)
		default:
			t.warn("unknown chunk type %#04x skipped", c.Type)
		}
		return nil
	})
	if err != nil {
		if len(t.values) == 0 {
			return nil, err
		}
		t.warn("parsing stopped early: %v", err)
	}
	if packages == 0 {
		return nil, errors.New("arsc: no package in resource table")
	}
	return t, nil
}

func (t *Table) warn(format string, args ...any) {
	if len(t.Warnings) < maxWarnings {
		t.Warnings = append(t.Warnings, fmt.Sprintf(format, args...))
	} else if len(t.Warnings) == maxWarnings {
		t.Warnings = append(t.Warnings, "too many warnings; further ones omitted")
	}
}

func (t *Table) parsePackage(c android.Chunk, global *android.StringPool) error {
	d := c.Data
	if c.HeaderSize < 284 {
		return fmt.Errorf("%w: package header size %d too small", android.ErrMalformed, c.HeaderSize)
	}
	pkgID := android.U32(d, 8)
	if pkgID > 0xFF {
		return fmt.Errorf("%w: package ID %#x out of range", android.ErrMalformed, pkgID)
	}
	var typeIDOffset uint32
	if c.HeaderSize >= 288 {
		typeIDOffset = android.U32(d, 284)
	}

	pool := func(off uint32, what string) *android.StringPool {
		if off == 0 || uint64(off) >= uint64(len(d)) {
			return nil
		}
		pc, err := android.ReadChunk(d, int(off))
		if err != nil || pc.Type != android.ChunkStringPool {
			t.warn("package %#x: cannot read %s string pool", pkgID, what)
			return nil
		}
		p, err := android.ParseStringPool(pc)
		if err != nil {
			t.warn("package %#x: %s string pool: %v", pkgID, what, err)
			return nil
		}
		return p
	}
	typeStrings := pool(android.U32(d, 268), "type")
	keyStrings := pool(android.U32(d, 276), "key")

	return android.Children(d[c.HeaderSize:], func(cc android.Chunk) error {
		switch cc.Type {
		case android.ChunkTableType:
			t.parseType(cc, pkgID, typeIDOffset, global, typeStrings, keyStrings)
		case android.ChunkStringPool, android.ChunkTableTypeSpec, android.ChunkTableLibrary,
			android.ChunkTableOverlayable, 0x0205, 0x0206: // staged alias, overlayable policy
		default:
			t.warn("package %#x: unknown chunk type %#04x skipped", pkgID, cc.Type)
		}
		return nil
	})
}

func (t *Table) parseType(c android.Chunk, pkgID, typeIDOffset uint32, global, typeStrings, keyStrings *android.StringPool) {
	d := c.Data
	hdr := int(c.HeaderSize)
	if hdr < 20 {
		t.warn("type chunk header size %d too small", hdr)
		return
	}
	typeID := uint32(d[8])
	flags := d[9]
	count := int(android.U32(d, 12))
	entriesStart := int(android.U32(d, 16))
	if typeID == 0 {
		t.warn("type chunk with type ID 0 skipped")
		return
	}
	isDefault := isDefaultConfig(d[20:hdr])

	width := 4
	if flags&(typeFlagSparse|typeFlagOffset16) != 0 {
		width = 2
		if flags&typeFlagSparse != 0 {
			width = 4 // u16 index + u16 offset
		}
	}
	if hdr+count*width > len(d) || count < 0 {
		fit := (len(d) - hdr) / width
		t.warn("type %d: %d entries declared, only %d fit", typeID, count, fit)
		count = fit
	}
	if entriesStart < hdr || entriesStart > len(d) {
		t.warn("type %d: entries start %d out of bounds", typeID, entriesStart)
		return
	}

	typeName, _ := typeStrings.Get(typeID - 1)
	resType := typeID + typeIDOffset
	if resType > 0xFF {
		t.warn("type %d: type ID with offset out of range", typeID)
		return
	}

	for i := range count {
		var idx, off int
		switch {
		case flags&typeFlagSparse != 0:
			idx = int(android.U16(d, hdr+4*i))
			off = int(android.U16(d, hdr+4*i+2)) * 4
		case flags&typeFlagOffset16 != 0:
			o := android.U16(d, hdr+2*i)
			if o == noEntry16 {
				continue
			}
			idx, off = i, int(o)*4
		default:
			o := android.U32(d, hdr+4*i)
			if o == android.NoIndex {
				continue
			}
			idx, off = i, int(o)
		}
		if idx > 0xFFFF {
			continue
		}
		id := pkgID<<24 | resType<<16 | uint32(idx) // #nosec G115 -- idx <= 0xFFFF
		v, key, ok := t.readEntry(d, entriesStart+off, global)
		if !ok {
			continue
		}
		if keyName, ok := keyStrings.Get(key); ok && typeName != "" {
			t.names[id] = typeName + "/" + keyName
		}
		if old, exists := t.values[id]; exists && (old.isDefault || !isDefault) {
			continue
		}
		t.values[id] = value{v: v, isDefault: isDefault}
	}
}

// readEntry decodes the entry at off. ok is false for complex entries and
// entries out of bounds.
func (t *Table) readEntry(d []byte, off int, global *android.StringPool) (v android.Value, key uint32, ok bool) {
	if off < 0 || off+8 > len(d) {
		t.warn("entry at %d out of bounds", off)
		return v, 0, false
	}
	size16 := android.U16(d, off)
	size := int(size16)
	flags := android.U16(d, off+2)
	switch {
	case flags&entryFlagCompact != 0:
		key = uint32(size16) // compact entries store the key index here
		v = android.Value{Type: uint8(flags >> 8), Data: android.U32(d, off+4)}
	case flags&entryFlagComplex != 0:
		return v, 0, false
	default:
		key = android.U32(d, off+4)
		voff := off + size
		if size < 8 || voff+8 > len(d) {
			t.warn("entry at %d: value out of bounds", off)
			return v, 0, false
		}
		v = android.Value{Type: d[voff+3], Data: android.U32(d, voff+4)}
	}
	if v.Type == android.TypeString {
		s, found := global.Get(v.Data)
		if !found {
			t.warn("entry at %d: string %d out of range", off, v.Data)
		}
		v.Str = s
	}
	return v, key, true
}

// isDefaultConfig reports whether a ResTable_config (starting with its
// size field) selects nothing, i.e. is the default configuration.
func isDefaultConfig(cfg []byte) bool {
	size := int(android.U32(cfg, 0))
	end := min(size, len(cfg))
	for i := 4; i < end; i++ {
		if cfg[i] != 0 {
			return false
		}
	}
	return true
}

// Lookup returns the value of a resource ID, preferring the default
// configuration. References are not followed.
func (t *Table) Lookup(id uint32) (android.Value, bool) {
	v, ok := t.values[id]
	return v.v, ok
}

// Resolve follows references starting at v until it reaches a value that
// is not a reference. It returns false if a reference cannot be found or
// the chain is too long (e.g. a cycle).
func (t *Table) Resolve(v android.Value) (android.Value, bool) {
	for range maxRefDepth {
		if !v.IsReference() {
			return v, true
		}
		next, ok := t.Lookup(v.Data)
		if !ok {
			return v, false
		}
		v = next
	}
	return v, !v.IsReference()
}

// Name returns the "type/name" of a resource ID, e.g.
// "xml/network_security_config", or "" if unknown.
func (t *Table) Name(id uint32) string {
	return t.names[id]
}

// ForEachString calls fn for every resource whose value is a string, with
// its ID and "type/name" ("" if unknown), in resource ID order, so that
// reports do not change from one run to the next.
func (t *Table) ForEachString(fn func(id uint32, name, s string)) {
	for _, id := range slices.Sorted(maps.Keys(t.values)) {
		if v := t.values[id]; v.v.Type == android.TypeString {
			fn(id, t.names[id], v.v.Str)
		}
	}
}

// Len returns the number of resources with a simple value.
func (t *Table) Len() int {
	return len(t.values)
}
