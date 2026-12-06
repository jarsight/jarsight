package axml

import (
	"errors"
	"fmt"

	"github.com/jarsight/jarsight/internal/android"
	"github.com/jarsight/jarsight/internal/android/pb"
)

// ParseProto parses an XML file compiled to aapt2's protobuf format
// (XmlNode in Resources.proto), as stored in Android App Bundles, with
// DefaultLimits. The result has the same shape as Parse's, so callers do
// not need to know the format.
func ParseProto(data []byte) (*Document, error) {
	return ParseProtoWithLimits(data, DefaultLimits)
}

// ParseProtoWithLimits parses a protobuf XML document.
func ParseProtoWithLimits(data []byte, limits Limits) (*Document, error) {
	p := &protoParser{doc: &Document{}, limits: limits}
	root, err := p.node(data, 0)
	if errors.Is(err, errStop) {
		err = nil
	}
	if err != nil {
		if root == nil {
			return nil, err
		}
		p.warn("parsing stopped early: %v", err)
	}
	if root == nil {
		return nil, ErrNoRoot
	}
	p.doc.Root = root
	return p.doc, nil
}

type protoParser struct {
	doc       *Document
	limits    Limits
	elements  int
	truncated bool
}

func (p *protoParser) warn(format string, args ...any) {
	switch {
	case len(p.doc.Warnings) < maxWarnings:
		p.doc.Warnings = append(p.doc.Warnings, fmt.Sprintf(format, args...))
	case !p.truncated:
		p.truncated = true
		p.doc.Warnings = append(p.doc.Warnings, "too many warnings; further ones omitted")
	}
}

// node decodes an XmlNode holding an element, or returns nil for a text
// node.
//
//	message XmlNode { oneof node { XmlElement element = 1; string text = 2; } SourcePosition source = 3; }
func (p *protoParser) node(b []byte, depth int) (*Element, error) {
	var el *Element
	var line uint32
	var elemData []byte
	r := pb.NewReader(b)
	var f pb.Field
	for r.Next(&f) {
		switch f.Num {
		case 1:
			elemData = f.Bytes
		case 3:
			line = pb.Uint32Field(f.Bytes, 1)
		}
	}
	if err := r.Err(); err != nil {
		return nil, err
	}
	if elemData == nil {
		return nil, nil
	}
	if depth >= p.limits.MaxDepth {
		p.warn("element nesting deeper than %d; rest of document ignored", p.limits.MaxDepth)
		return nil, errStop
	}
	if p.elements >= p.limits.MaxElements {
		p.warn("more than %d elements; rest of document ignored", p.limits.MaxElements)
		return nil, errStop
	}
	p.elements++
	el = &Element{Line: line}
	err := p.element(el, elemData, depth)
	return el, err
}

// element decodes an XmlElement into el.
//
//	message XmlElement {
//	  repeated XmlNamespace namespace_declaration = 1;
//	  string namespace_uri = 2; string name = 3;
//	  repeated XmlAttribute attribute = 4; repeated XmlNode child = 5;
//	}
func (p *protoParser) element(el *Element, b []byte, depth int) error {
	r := pb.NewReader(b)
	var f pb.Field
	for r.Next(&f) {
		switch f.Num {
		case 2:
			el.Namespace = f.String()
		case 3:
			el.Name = f.String()
		case 4:
			a, err := p.attr(f.Bytes)
			if err != nil {
				p.warn("element %q: bad attribute skipped: %v", el.Name, err)
				continue
			}
			if a.ResID != 0 {
				if _, dup := el.AttrByID(a.ResID); dup {
					p.warn("element %q: duplicate attribute %#x; first one kept", el.Name, a.ResID)
				}
			}
			el.Attrs = append(el.Attrs, a)
		case 5:
			if text, ok := textNode(f.Bytes); ok {
				el.Text += text
				continue
			}
			child, err := p.node(f.Bytes, depth+1)
			if child != nil {
				el.Children = append(el.Children, child)
			}
			if err != nil {
				return err
			}
		}
	}
	return r.Err()
}

// textNode returns the text of an XmlNode that holds text.
func textNode(b []byte) (string, bool) {
	r := pb.NewReader(b)
	var f pb.Field
	for r.Next(&f) {
		if f.Num == 2 && f.Wire == pb.Bytes {
			return f.String(), true
		}
	}
	return "", false
}

// attr decodes an XmlAttribute. The compiled value is what Android reads.
// As in binary XML compiled by aapt2, typed values (booleans, integers,
// references) carry no string.
//
//	message XmlAttribute {
//	  string namespace_uri = 1; string name = 2; string value = 3;
//	  SourcePosition source = 4; uint32 resource_id = 5; Item compiled_item = 6;
//	}
func (p *protoParser) attr(b []byte) (Attr, error) {
	var a Attr
	var raw string
	var compiled []byte
	r := pb.NewReader(b)
	var f pb.Field
	for r.Next(&f) {
		switch f.Num {
		case 1:
			a.Namespace = f.String()
		case 2:
			a.Name = f.String()
		case 3:
			raw = f.String()
		case 5:
			a.ResID = f.Uint32()
		case 6:
			compiled = f.Bytes
		}
	}
	if err := r.Err(); err != nil {
		return Attr{}, err
	}
	if compiled == nil {
		a.Value = android.Value{Type: android.TypeString, Str: raw}
		return a, nil
	}
	v, err := android.ProtoItem(compiled)
	if err != nil {
		return Attr{}, err
	}
	a.Value = v
	return a, nil
}
