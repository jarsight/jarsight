package apkgen

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jarsight/jarsight/internal/android"
)

// AndroidNS is the namespace URI of android:* attributes.
const AndroidNS = android.NS

// AndroidAttrID returns the framework resource ID of an android:* attribute.
func AndroidAttrID(name string) (uint32, bool) {
	id, ok := android.AttrIDs[name]
	return id, ok
}

// Local aliases keep the encoder readable.
const (
	chunkStringPool     = android.ChunkStringPool
	chunkXML            = android.ChunkXML
	chunkXMLStartNS     = android.ChunkXMLStartNS
	chunkXMLEndNS       = android.ChunkXMLEndNS
	chunkXMLStartElem   = android.ChunkXMLStartElement
	chunkXMLEndElem     = android.ChunkXMLEndElement
	chunkXMLCData       = android.ChunkXMLCData
	chunkXMLResourceMap = android.ChunkXMLResourceMap

	typeReference = android.TypeReference
	typeString    = android.TypeString
	typeIntDec    = android.TypeIntDec
	typeIntBool   = android.TypeIntBool

	noIndex = android.NoIndex
)

var (
	reInt = regexp.MustCompile(`^-?[0-9]+$`)
	reRef = regexp.MustCompile(`^@0x[0-9a-fA-F]{8}$`)
)

type xmlNode struct {
	name     xml.Name
	attrs    []xml.Attr
	text     string
	children []*xmlNode
	line     int
}

type nsDecl struct {
	prefix, uri string
}

// AXMLOptions tweaks the binary output of EncodeAXMLWith.
type AXMLOptions struct {
	// UTF8 writes the string pool in UTF-8 instead of UTF-16.
	UTF8 bool
	// NoResourceMap omits the resource map, as in a hand-crafted file.
	NoResourceMap bool
	// RenameAttrs replaces attribute names in the string pool, keeping
	// their resource IDs, to simulate an obfuscated manifest.
	RenameAttrs map[string]string
}

// EncodeAXML compiles a textual XML document into Android binary XML (AXML),
// the format of AndroidManifest.xml and res/xml/*.xml inside an APK.
//
// Attribute values are typed the way aapt2 types them:
//   - "true" / "false"        -> boolean
//   - decimal integers         -> integer
//   - "@0x7f0f0001" (8 hex)    -> resource reference
//   - anything else            -> string
//
// Known android:* attributes get their framework resource ID in the resource
// map. Namespace declarations may appear on any element but are emitted once,
// around the whole document. Element text is emitted as a single CDATA node
// before the element's children; comments are dropped.
func EncodeAXML(doc string) ([]byte, error) {
	return EncodeAXMLWith(doc, AXMLOptions{})
}

// EncodeAXMLWith is EncodeAXML with options.
func EncodeAXMLWith(doc string, opts AXMLOptions) ([]byte, error) {
	root, nss, err := parseXML(doc)
	if err != nil {
		return nil, err
	}

	p := newStringPool(root, nss)

	var body bytes.Buffer
	for _, ns := range nss {
		writeNamespace(&body, chunkXMLStartNS, p, ns)
	}
	if err := writeElement(&body, p, root, nss); err != nil {
		return nil, err
	}
	for i := len(nss) - 1; i >= 0; i-- {
		writeNamespace(&body, chunkXMLEndNS, p, nss[i])
	}

	strs := slices.Clone(p.strs)
	for i, s := range strs {
		if i < len(p.ids) {
			if renamed, ok := opts.RenameAttrs[s]; ok {
				strs[i] = renamed
			}
		}
	}
	poolChunk := EncodeStringPool(strs, opts.UTF8)
	var resMap []byte
	if !opts.NoResourceMap {
		resMap = p.encodeResourceMap()
	}

	var out bytes.Buffer
	total := 8 + len(poolChunk) + len(resMap) + body.Len()
	writeChunkHeader(&out, chunkXML, 8, total)
	out.Write(poolChunk)
	out.Write(resMap)
	out.Write(body.Bytes())
	return out.Bytes(), nil
}

func parseXML(doc string) (*xmlNode, []nsDecl, error) {
	dec := xml.NewDecoder(strings.NewReader(doc))
	var (
		stack []*xmlNode
		root  *xmlNode
		nss   []nsDecl
	)
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("apkgen: parse XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			line, _ := dec.InputPos()
			n := &xmlNode{name: t.Name, line: line}
			for _, a := range t.Attr {
				switch {
				case a.Name.Space == "xmlns":
					if !slices.ContainsFunc(nss, func(d nsDecl) bool { return d.prefix == a.Name.Local }) {
						nss = append(nss, nsDecl{prefix: a.Name.Local, uri: a.Value})
					}
				case a.Name.Space == "" && a.Name.Local == "xmlns":
					return nil, nil, errors.New("apkgen: default namespaces are not supported")
				default:
					n.attrs = append(n.attrs, a)
				}
			}
			if len(stack) == 0 {
				if root != nil {
					return nil, nil, errors.New("apkgen: multiple root elements")
				}
				root = n
			} else {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, n)
			}
			stack = append(stack, n)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if text := strings.TrimSpace(string(t)); text != "" {
				if len(stack) == 0 {
					return nil, nil, fmt.Errorf("apkgen: text outside the root element: %q", text)
				}
				stack[len(stack)-1].text += text
			}
		}
	}
	if root == nil {
		return nil, nil, errors.New("apkgen: empty document")
	}
	return root, nss, nil
}

// orderedAttrs returns the attributes in the order aapt2 writes them:
// those with a resource ID first, sorted by ID, then the rest as written.
func orderedAttrs(attrs []xml.Attr) []xml.Attr {
	out := slices.Clone(attrs)
	slices.SortStableFunc(out, func(a, b xml.Attr) int {
		ida, oka := attrID(a)
		idb, okb := attrID(b)
		switch {
		case oka && okb:
			return int(int64(ida) - int64(idb))
		case oka:
			return -1
		case okb:
			return 1
		}
		return 0
	})
	return out
}

func attrID(a xml.Attr) (uint32, bool) {
	if a.Name.Space != AndroidNS {
		return 0, false
	}
	return AndroidAttrID(a.Name.Local)
}

// stringPool holds the document's strings. Attribute names that have a
// resource ID come first, in the same order as the resource map.
type stringPool struct {
	strs  []string
	index map[string]uint32
	ids   []uint32
}

func newStringPool(root *xmlNode, nss []nsDecl) *stringPool {
	p := &stringPool{index: make(map[string]uint32)}

	var mapped []xml.Attr
	walk(root, func(n *xmlNode) {
		for _, a := range n.attrs {
			if _, ok := attrID(a); ok {
				mapped = append(mapped, a)
			}
		}
	})
	for _, a := range orderedAttrs(mapped) {
		if _, seen := p.index[a.Name.Local]; !seen {
			id, _ := attrID(a)
			p.add(a.Name.Local)
			p.ids = append(p.ids, id)
		}
	}

	for _, ns := range nss {
		p.add(ns.prefix)
		p.add(ns.uri)
	}
	walk(root, func(n *xmlNode) {
		p.add(n.name.Space)
		p.add(n.name.Local)
		p.add(n.text)
		for _, a := range n.attrs {
			p.add(a.Name.Space)
			p.add(a.Name.Local)
			if kind, _ := valueType(a.Value); kind == typeString {
				p.add(a.Value)
			}
		}
	})
	return p
}

func walk(n *xmlNode, fn func(*xmlNode)) {
	fn(n)
	for _, c := range n.children {
		walk(c, fn)
	}
}

func (p *stringPool) add(s string) {
	if s == "" {
		return
	}
	if _, ok := p.index[s]; ok {
		return
	}
	p.index[s] = uint32(len(p.strs))
	p.strs = append(p.strs, s)
}

// ref returns the pool index of s, or noIndex for the empty string.
func (p *stringPool) ref(s string) uint32 {
	if s == "" {
		return noIndex
	}
	return p.index[s]
}

func (p *stringPool) encodeResourceMap() []byte {
	if len(p.ids) == 0 {
		return nil
	}
	var out bytes.Buffer
	writeChunkHeader(&out, chunkXMLResourceMap, 8, 8+4*len(p.ids))
	for _, id := range p.ids {
		le32(&out, id)
	}
	return out.Bytes()
}

func writeNamespace(w *bytes.Buffer, typ uint16, p *stringPool, ns nsDecl) {
	writeChunkHeader(w, typ, 16, 24)
	le32(w, 1)       // lineNumber
	le32(w, noIndex) // comment
	le32(w, p.ref(ns.prefix))
	le32(w, p.ref(ns.uri))
}

func writeElement(w *bytes.Buffer, p *stringPool, n *xmlNode, nss []nsDecl) error {
	attrs := orderedAttrs(n.attrs)
	for _, a := range attrs {
		if a.Name.Space != "" && !slices.ContainsFunc(nss, func(d nsDecl) bool { return d.uri == a.Name.Space }) {
			return fmt.Errorf("apkgen: attribute %s uses an undeclared namespace", a.Name.Local)
		}
	}

	const attrSize = 20
	writeChunkHeader(w, chunkXMLStartElem, 16, 16+20+attrSize*len(attrs))
	le32(w, uint32(n.line))
	le32(w, noIndex)
	le32(w, p.ref(n.name.Space))
	le32(w, p.ref(n.name.Local))
	le16(w, 20)       // attributeStart
	le16(w, attrSize) // attributeSize
	le16(w, uint16(len(attrs)))
	le16(w, 0) // idIndex
	le16(w, 0) // classIndex
	le16(w, 0) // styleIndex
	for _, a := range attrs {
		kind, data := valueType(a.Value)
		raw := noIndex
		if kind == typeString {
			raw = p.ref(a.Value)
			data = raw
		}
		le32(w, p.ref(a.Name.Space))
		le32(w, p.ref(a.Name.Local))
		le32(w, raw)
		writeResValue(w, kind, data)
	}

	if n.text != "" {
		writeChunkHeader(w, chunkXMLCData, 16, 28)
		le32(w, uint32(n.line))
		le32(w, noIndex)
		le32(w, p.ref(n.text))
		writeResValue(w, typeString, p.ref(n.text))
	}

	for _, c := range n.children {
		if err := writeElement(w, p, c, nss); err != nil {
			return err
		}
	}

	writeChunkHeader(w, chunkXMLEndElem, 16, 24)
	le32(w, uint32(n.line))
	le32(w, noIndex)
	le32(w, p.ref(n.name.Space))
	le32(w, p.ref(n.name.Local))
	return nil
}

// writeResValue writes a Res_value.
func writeResValue(w *bytes.Buffer, kind uint8, data uint32) {
	le16(w, 8) // size
	w.WriteByte(0)
	w.WriteByte(kind)
	le32(w, data)
}

// valueType infers the Res_value type and data of an attribute value.
// For strings the data is filled in by the caller (the pool index).
func valueType(v string) (kind uint8, data uint32) {
	switch {
	case v == "true":
		return typeIntBool, 0xFFFFFFFF
	case v == "false":
		return typeIntBool, 0
	case reRef.MatchString(v):
		n, _ := strconv.ParseUint(v[3:], 16, 32)
		return typeReference, uint32(n)
	case reInt.MatchString(v):
		if n, err := strconv.ParseInt(v, 10, 32); err == nil {
			return typeIntDec, uint32(int32(n))
		}
	}
	return typeString, 0
}

func writeChunkHeader(w *bytes.Buffer, typ uint16, headerSize uint16, size int) {
	le16(w, typ)
	le16(w, headerSize)
	le32(w, uint32(size))
}

func le16(w *bytes.Buffer, v uint16) { _ = binary.Write(w, binary.LittleEndian, v) }
func le32(w *bytes.Buffer, v uint32) { _ = binary.Write(w, binary.LittleEndian, v) }
