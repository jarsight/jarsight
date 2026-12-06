package apkgen

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
)

// ELF describes a synthetic ELF64 (AArch64) shared library, valid enough
// for debug/elf: program headers, dynamic symbols and a dynamic section.
// The zero value is a library with every mitigation, importing nothing.
type ELF struct {
	Type       elf.Type // ET_DYN unless set
	NoGNUStack bool     // no PT_GNU_STACK header
	ExecStack  bool     // executable stack
	WX         bool     // writable and executable PT_LOAD
	NoRELRO    bool     // no PT_GNU_RELRO
	TextRel    bool     // DT_TEXTREL
	NoRelocs   bool     // no relocation tables
	// Imports are undefined dynamic symbols, e.g. "memcpy".
	Imports []string
	// Sections are extra empty sections, e.g. ".note.go.buildid".
	Sections []string
	// Data is appended to the file, e.g. version strings.
	Data string
}

// Bytes encodes the library.
func (s ELF) Bytes() []byte {
	le := binary.LittleEndian

	// Strings and symbols.
	dynstr := []byte{0}
	strIndex := func(tab *[]byte, name string) uint32 {
		i := uint32(len(*tab)) // #nosec G115 -- small test data
		*tab = append(*tab, name...)
		*tab = append(*tab, 0)
		return i
	}
	var dynsym bytes.Buffer
	_ = binary.Write(&dynsym, le, elf.Sym64{})
	for _, name := range s.Imports {
		_ = binary.Write(&dynsym, le, elf.Sym64{
			Name: strIndex(&dynstr, name),
			Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC),
		})
	}
	var dynamic bytes.Buffer
	var dyn []elf.Dyn64
	if !s.NoRelocs {
		dyn = append(dyn, elf.Dyn64{Tag: int64(elf.DT_RELA), Val: 0x1000})
	}
	if s.TextRel {
		dyn = append(dyn, elf.Dyn64{Tag: int64(elf.DT_TEXTREL)})
	}
	dyn = append(dyn, elf.Dyn64{Tag: int64(elf.DT_NULL)})
	for _, d := range dyn {
		_ = binary.Write(&dynamic, le, d)
	}

	// Program headers.
	var progs []elf.Prog64
	load := elf.Prog64{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X)}
	if s.WX {
		load.Flags |= uint32(elf.PF_W)
	}
	progs = append(progs, load, elf.Prog64{Type: uint32(elf.PT_DYNAMIC), Flags: uint32(elf.PF_R | elf.PF_W)})
	if !s.NoGNUStack {
		st := elf.Prog64{Type: uint32(elf.PT_GNU_STACK), Flags: uint32(elf.PF_R | elf.PF_W)}
		if s.ExecStack {
			st.Flags |= uint32(elf.PF_X)
		}
		progs = append(progs, st)
	}
	if !s.NoRELRO {
		progs = append(progs, elf.Prog64{Type: uint32(elf.PT_GNU_RELRO), Flags: uint32(elf.PF_R)})
	}

	// Sections: null, .dynstr, .dynsym, .dynamic, extras, .shstrtab.
	shstr := []byte{0}
	type sec struct {
		name       string
		typ        elf.SectionType
		data       []byte
		link       uint32
		entsize    uint64
		nameOffset uint32
	}
	secs := []sec{
		{name: ".dynstr", typ: elf.SHT_STRTAB, data: dynstr},
		{name: ".dynsym", typ: elf.SHT_DYNSYM, data: dynsym.Bytes(), link: 1, entsize: elf.Sym64Size},
		{name: ".dynamic", typ: elf.SHT_DYNAMIC, data: dynamic.Bytes(), link: 1, entsize: 16},
	}
	for _, n := range s.Sections {
		secs = append(secs, sec{name: n, typ: elf.SHT_PROGBITS})
	}
	secs = append(secs, sec{name: ".shstrtab", typ: elf.SHT_STRTAB})
	for i := range secs {
		secs[i].nameOffset = strIndex(&shstr, secs[i].name)
	}
	secs[len(secs)-1].data = shstr

	const ehsize, phsize, shsize = 64, 56, 64
	off := uint64(ehsize + phsize*len(progs))
	var body bytes.Buffer
	offsets := make([]uint64, len(secs))
	for i, sc := range secs {
		offsets[i] = off + uint64(body.Len())
		body.Write(sc.data)
	}
	body.WriteString(s.Data)
	shoff := off + uint64(body.Len())

	typ := s.Type
	if typ == 0 {
		typ = elf.ET_DYN
	}
	hdr := elf.Header64{
		Type: uint16(typ), Machine: uint16(elf.EM_AARCH64), Version: uint32(elf.EV_CURRENT),
		Phoff: ehsize, Shoff: shoff, Ehsize: ehsize,
		Phentsize: phsize, Phnum: uint16(len(progs)), // #nosec G115 -- small test data
		Shentsize: shsize, Shnum: uint16(len(secs) + 1), Shstrndx: uint16(len(secs)), // #nosec G115 -- small test data
	}
	copy(hdr.Ident[:], elf.ELFMAG)
	hdr.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	hdr.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	hdr.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)

	var out bytes.Buffer
	_ = binary.Write(&out, le, hdr)
	for _, p := range progs {
		_ = binary.Write(&out, le, p)
	}
	out.Write(body.Bytes())
	_ = binary.Write(&out, le, elf.Section64{})
	for i, sc := range secs {
		_ = binary.Write(&out, le, elf.Section64{
			Name: sc.nameOffset, Type: uint32(sc.typ), Off: offsets[i],
			Size: uint64(len(sc.data)), Link: sc.link, Addralign: 1, Entsize: sc.entsize,
		})
	}
	return out.Bytes()
}
