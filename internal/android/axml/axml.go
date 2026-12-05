// Package axml parses Android binary XML (AXML), the compiled format of
// AndroidManifest.xml and res/xml/*.xml inside an APK.
//
// The parser mirrors how Android reads these files rather than how they
// "should" look, because malware and packers exploit the difference:
//
//   - android:* attributes carry the framework resource ID from the
//     resource map. Android identifies them only by that ID, so callers
//     should use Element.AttrByID; the name in the string pool may be
//     renamed or blanked without changing the meaning.
//   - Unknown chunks are skipped, damaged strings decode as "", and the
//     declared file size is clamped to the real one. Each anomaly is
//     recorded as a warning instead of aborting the parse.
//
// Resource use is bounded by Limits.
package axml

import (
	"errors"
	"fmt"

	"github.com/jarsight/jarsight/internal/android"
)

// ErrNoRoot is returned when the document contains no element.
var ErrNoRoot = errors.New("axml: document has no root element")

// maxWarnings caps the number of warnings recorded for one document.
const maxWarnings = 50

// Attr is an attribute of an element.
type Attr struct {
	// Namespace is the namespace URI, e.g. android.NS, or "".
	Namespace string
	// Name is the name stored in the string pool. It may be obfuscated.
	Name string
	// ResID is the resource ID from the resource map, or 0 if none.
	ResID uint32
	// Value is the typed value. For strings, Value.Str holds the string.
	Value android.Value
}

// Element is an XML element.
type Element struct {
	Namespace string
	Name      string
	Attrs     []Attr
	// Text is the concatenated text content of the element.
	Text     string
	Children []*Element
	Line     uint32
}

// AttrByID returns the first attribute with the given resource ID.
func (e *Element) AttrByID(id uint32) (Attr, bool) {
	for _, a := range e.Attrs {
		if a.ResID == id {
			return a, true
		}
	}
	return Attr{}, false
}

// AttrByName returns the first attribute with the given namespace and name.
// Use it only for attributes without a resource ID (e.g. "package" in the
// manifest, or attributes in network security config files).
func (e *Element) AttrByName(namespace, name string) (Attr, bool) {
	for _, a := range e.Attrs {
		if a.Namespace == namespace && a.Name == name {
			return a, true
		}
	}
	return Attr{}, false
}

// ChildrenNamed returns the direct children with the given local name.
func (e *Element) ChildrenNamed(name string) []*Element {
	var out []*Element
	for _, c := range e.Children {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

// Document is a parsed binary XML file.
type Document struct {
	Root *Element
	// Warnings lists anomalies that did not stop the parse.
	Warnings []string
}

// Limits bounds the resources used while parsing.
type Limits struct {
	// MaxDepth is the maximum element nesting depth.
	MaxDepth int
	// MaxElements is the maximum number of elements.
	MaxElements int
}

// DefaultLimits are far above what real manifests need.
var DefaultLimits = Limits{MaxDepth: 64, MaxElements: 200_000}

// Parse parses a binary XML document with DefaultLimits.
func Parse(data []byte) (*Document, error) {
	return ParseWithLimits(data, DefaultLimits)
}

type parser struct {
	doc       *Document
	limits    Limits
	pool      *android.StringPool
	resMap    []uint32
	stack     []*Element
	elements  int
	seenTypes map[uint16]bool
	truncated bool
}

// ParseWithLimits parses a binary XML document.
func ParseWithLimits(data []byte, limits Limits) (*Document, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("%w: %d bytes is too short for binary XML", android.ErrMalformed, len(data))
	}
	p := &parser{doc: &Document{}, limits: limits, seenTypes: map[uint16]bool{}}

	typ := android.U16(data, 0)
	hdrSize := int(android.U16(data, 2))
	size := uint64(android.U32(data, 4))
	if typ != android.ChunkXML {
		// Android does not reject an unexpected file type; tools that do
		// are defeated by flipping it.
		p.warn("unexpected file chunk type %#04x (want %#04x)", typ, android.ChunkXML)
	}
	if hdrSize < 8 || hdrSize > len(data) {
		return nil, fmt.Errorf("%w: invalid header size %d", android.ErrMalformed, hdrSize)
	}
	if size != uint64(len(data)) {
		p.warn("declared size %d differs from actual size %d", size, len(data))
		if size > uint64(len(data)) || size < uint64(hdrSize) {
			size = uint64(len(data))
		}
	}

	err := android.Children(data[hdrSize:size], p.chunk)
	if errors.Is(err, errStop) {
		err = nil
	}
	if err != nil {
		if p.doc.Root == nil {
			return nil, err
		}
		// Keep what was parsed before the damage.
		p.warn("parsing stopped early: %v", err)
	}
	if p.doc.Root == nil {
		return nil, ErrNoRoot
	}
	return p.doc, nil
}

// errStop ends the parse without error (a limit was reached).
var errStop = errors.New("stop")

func (p *parser) warn(format string, args ...any) {
	switch {
	case len(p.doc.Warnings) < maxWarnings:
		p.doc.Warnings = append(p.doc.Warnings, fmt.Sprintf(format, args...))
	case !p.truncated:
		p.truncated = true
		p.doc.Warnings = append(p.doc.Warnings, "too many warnings; further ones omitted")
	}
}

func (p *parser) str(ref uint32) string {
	if ref == android.NoIndex {
		return ""
	}
	s, ok := p.pool.Get(ref)
	if !ok {
		p.warn("string reference %d out of range", ref)
	}
	return s
}

func (p *parser) chunk(c android.Chunk) error {
	switch c.Type {
	case android.ChunkStringPool:
		if p.pool != nil {
			p.warn("extra string pool ignored")
			return nil
		}
		pool, err := android.ParseStringPool(c)
		if err != nil {
			return err
		}
		if pool.Invalid > 0 {
			p.warn("%d damaged strings in the string pool", pool.Invalid)
		}
		p.pool = pool
	case android.ChunkXMLResourceMap:
		if p.resMap != nil {
			p.warn("extra resource map ignored")
			return nil
		}
		body := c.Body()
		p.resMap = make([]uint32, len(body)/4)
		for i := range p.resMap {
			p.resMap[i] = android.U32(body, 4*i)
		}
	case android.ChunkXMLStartNS, android.ChunkXMLEndNS:
		// Namespace URIs are read from each attribute; prefixes are irrelevant.
	case android.ChunkXMLStartElement:
		return p.startElement(c)
	case android.ChunkXMLEndElement:
		if len(p.stack) == 0 {
			p.warn("unbalanced end element")
			return nil
		}
		p.stack = p.stack[:len(p.stack)-1]
	case android.ChunkXMLCData:
		if len(p.stack) > 0 && p.pool != nil {
			p.stack[len(p.stack)-1].Text += p.str(android.U32(c.Data, int(c.HeaderSize)))
		}
	default:
		if !p.seenTypes[c.Type] {
			p.seenTypes[c.Type] = true
			p.warn("unknown chunk type %#04x skipped", c.Type)
		}
	}
	return nil
}

func (p *parser) startElement(c android.Chunk) error {
	if p.pool == nil {
		return fmt.Errorf("%w: element before string pool", android.ErrMalformed)
	}
	if len(p.stack) >= p.limits.MaxDepth {
		p.warn("element nesting deeper than %d; rest of document ignored", p.limits.MaxDepth)
		return errStop
	}
	if p.elements >= p.limits.MaxElements {
		p.warn("more than %d elements; rest of document ignored", p.limits.MaxElements)
		return errStop
	}
	p.elements++

	d := c.Data
	ext := int(c.HeaderSize)
	if ext+20 > len(d) {
		return fmt.Errorf("%w: start element chunk too small", android.ErrMalformed)
	}
	el := &Element{
		Line:      android.U32(d, 8),
		Namespace: p.str(android.U32(d, ext)),
		Name:      p.str(android.U32(d, ext+4)),
	}
	attrStart := ext + int(android.U16(d, ext+8))
	attrSize := int(android.U16(d, ext+10))
	attrCount := int(android.U16(d, ext+12))

	if attrCount > 0 && attrSize < 20 {
		p.warn("element %q: attribute size %d too small; attributes ignored", el.Name, attrSize)
		attrCount = 0
	}
	if attrCount > 0 && attrStart+attrCount*attrSize > len(d) {
		fit := max(0, (len(d)-attrStart)/attrSize)
		p.warn("element %q: %d attributes declared, only %d fit in the chunk", el.Name, attrCount, fit)
		attrCount = fit
	}
	for i := range attrCount {
		off := attrStart + i*attrSize
		nameRef := android.U32(d, off+4)
		a := Attr{
			Namespace: p.str(android.U32(d, off)),
			Name:      p.str(nameRef),
			Value: android.Value{
				Type: d[off+15],
				Data: android.U32(d, off+16),
			},
		}
		if uint64(nameRef) < uint64(len(p.resMap)) {
			a.ResID = p.resMap[nameRef]
		}
		raw := android.U32(d, off+8)
		switch {
		case a.Value.Type == android.TypeString:
			// Android reads the typed value; the raw string is advisory.
			a.Value.Str = p.str(a.Value.Data)
			if raw != android.NoIndex && raw != a.Value.Data {
				if rs := p.str(raw); rs != a.Value.Str {
					p.warn("element %q attribute %q: raw string %q differs from typed value %q", el.Name, a.Name, rs, a.Value.Str)
				}
			}
		case raw != android.NoIndex:
			a.Value.Str = p.str(raw)
		}
		if a.ResID != 0 {
			if _, dup := el.AttrByID(a.ResID); dup {
				p.warn("element %q: duplicate attribute %#x; first one kept", el.Name, a.ResID)
			}
		}
		el.Attrs = append(el.Attrs, a)
	}

	if len(p.stack) == 0 {
		if p.doc.Root != nil {
			p.warn("extra root element %q ignored", el.Name)
			return errStop
		}
		p.doc.Root = el
	} else {
		parent := p.stack[len(p.stack)-1]
		parent.Children = append(parent.Children, el)
	}
	p.stack = append(p.stack, el)
	return nil
}
