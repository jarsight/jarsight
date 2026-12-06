package main

import (
	"fmt"
	"strconv"
	"strings"
)

// The gitleaks configuration is TOML. Rather than adding a TOML module,
// this reads the subset that file uses: comments, [table] and [[array
// table]] headers, and key = value pairs whose values are strings ("..."
// or '''...'''), numbers, booleans or arrays of strings, possibly over
// several lines.

// tomlTable is a table: keys to values (string, float64, bool, []string).
type tomlTable map[string]any

// tomlDoc is the parsed file: the root table, and the array tables by
// their header ("rules", "rules.allowlists"), in order. Each
// "rules.allowlists" table is attached to the last "rules" table under
// the key "allowlists" as []tomlTable.
type tomlDoc struct {
	root   tomlTable
	tables map[string][]tomlTable
}

func parseTOML(src string) (*tomlDoc, error) {
	doc := &tomlDoc{root: tomlTable{}, tables: map[string][]tomlTable{}}
	cur := doc.root
	p := &tomlParser{s: src, line: 1}
	for {
		p.skipSpaceAndComments()
		if p.eof() {
			return doc, nil
		}
		switch {
		case strings.HasPrefix(p.rest(), "[["):
			name, err := p.header("[[", "]]")
			if err != nil {
				return nil, err
			}
			cur = tomlTable{}
			if parent, child, ok := strings.Cut(name, "."); ok {
				owners := doc.tables[parent]
				if len(owners) == 0 {
					return nil, p.errorf("[[%s]] before any [[%s]]", name, parent)
				}
				owner := owners[len(owners)-1]
				list, _ := owner[child].([]tomlTable)
				owner[child] = append(list, cur)
			} else {
				doc.tables[name] = append(doc.tables[name], cur)
			}
		case strings.HasPrefix(p.rest(), "["):
			name, err := p.header("[", "]")
			if err != nil {
				return nil, err
			}
			cur = tomlTable{}
			doc.root[name] = cur
		default:
			key, val, err := p.keyValue()
			if err != nil {
				return nil, err
			}
			cur[key] = val
		}
	}
}

type tomlParser struct {
	s    string
	i    int
	line int
}

func (p *tomlParser) eof() bool    { return p.i >= len(p.s) }
func (p *tomlParser) rest() string { return p.s[p.i:] }
func (p *tomlParser) errorf(format string, args ...any) error {
	return fmt.Errorf("toml line %d: %s", p.line, fmt.Sprintf(format, args...))
}

func (p *tomlParser) advance(n int) {
	p.line += strings.Count(p.s[p.i:p.i+n], "\n")
	p.i += n
}

// skipSpaceAndComments skips whitespace, newlines and # comments.
func (p *tomlParser) skipSpaceAndComments() {
	for !p.eof() {
		switch p.s[p.i] {
		case ' ', '\t', '\r', '\n':
			p.advance(1)
		case '#':
			end := strings.IndexByte(p.rest(), '\n')
			if end < 0 {
				end = len(p.rest())
			}
			p.advance(end)
		default:
			return
		}
	}
}

func (p *tomlParser) header(open, closing string) (string, error) {
	p.advance(len(open))
	end := strings.Index(p.rest(), closing)
	if end < 0 {
		return "", p.errorf("unterminated table header")
	}
	name := strings.TrimSpace(p.rest()[:end])
	p.advance(end + len(closing))
	return name, nil
}

func (p *tomlParser) keyValue() (string, any, error) {
	eq := strings.IndexByte(p.rest(), '=')
	nl := strings.IndexByte(p.rest(), '\n')
	if eq < 0 || (nl >= 0 && nl < eq) {
		return "", nil, p.errorf("expected key = value")
	}
	key := strings.TrimSpace(p.rest()[:eq])
	if key == "" || strings.ContainsAny(key, " \t\"'.[]") {
		return "", nil, p.errorf("unsupported key %q", key)
	}
	p.advance(eq + 1)
	for !p.eof() && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.advance(1)
	}
	val, err := p.value()
	return key, val, err
}

func (p *tomlParser) value() (any, error) {
	if p.eof() {
		return nil, p.errorf("missing value")
	}
	switch p.s[p.i] {
	case '[':
		return p.array()
	case '"', '\'':
		return p.str()
	default:
		end := strings.IndexAny(p.rest(), "\n#,]")
		if end < 0 {
			end = len(p.rest())
		}
		tok := strings.TrimSpace(p.rest()[:end])
		p.advance(end)
		switch tok {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
		f, err := strconv.ParseFloat(tok, 64)
		if err != nil {
			return nil, p.errorf("unsupported value %q", tok)
		}
		return f, nil
	}
}

func (p *tomlParser) array() ([]string, error) {
	p.advance(1)
	out := []string{}
	for {
		p.skipSpaceAndComments()
		if p.eof() {
			return nil, p.errorf("unterminated array")
		}
		if p.s[p.i] == ']' {
			p.advance(1)
			return out, nil
		}
		s, err := p.str()
		if err != nil {
			return nil, err
		}
		out = append(out, s)
		p.skipSpaceAndComments()
		if !p.eof() && p.s[p.i] == ',' {
			p.advance(1)
		}
	}
}

func (p *tomlParser) str() (string, error) {
	switch {
	case strings.HasPrefix(p.rest(), "'''"):
		end := strings.Index(p.rest()[3:], "'''")
		if end < 0 {
			return "", p.errorf("unterminated literal string")
		}
		s := p.rest()[3 : 3+end]
		p.advance(end + 6)
		// TOML trims a newline right after the opening delimiter.
		return strings.TrimPrefix(strings.TrimPrefix(s, "\r"), "\n"), nil
	case strings.HasPrefix(p.rest(), "'"):
		end := strings.IndexAny(p.rest()[1:], "'\n")
		if end < 0 || p.rest()[1+end] != '\'' {
			return "", p.errorf("unterminated literal string")
		}
		s := p.rest()[1 : 1+end]
		p.advance(end + 2)
		return s, nil
	case strings.HasPrefix(p.rest(), `"""`):
		return "", p.errorf("multi-line basic strings are not supported")
	case strings.HasPrefix(p.rest(), `"`):
		var b strings.Builder
		for j := p.i + 1; j < len(p.s); j++ {
			switch c := p.s[j]; c {
			case '"':
				p.advance(j + 1 - p.i)
				return b.String(), nil
			case '\n':
				return "", p.errorf("newline in string")
			case '\\':
				j++
				if j >= len(p.s) {
					return "", p.errorf("unterminated string")
				}
				switch e := p.s[j]; e {
				case '"', '\\':
					b.WriteByte(e)
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				case 'r':
					b.WriteByte('\r')
				case 'u', 'U':
					n := 4
					if e == 'U' {
						n = 8
					}
					if j+n >= len(p.s) {
						return "", p.errorf("short unicode escape")
					}
					r, err := strconv.ParseInt(p.s[j+1:j+1+n], 16, 32)
					if err != nil {
						return "", p.errorf("bad unicode escape")
					}
					b.WriteRune(rune(r))
					j += n
				default:
					return "", p.errorf("unsupported escape \\%c", e)
				}
			default:
				b.WriteByte(c)
			}
		}
		return "", p.errorf("unterminated string")
	}
	return "", p.errorf("expected a string")
}
