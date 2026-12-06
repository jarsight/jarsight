// Package regexsample generates strings that match a regular expression,
// to test secret detection rules imported without examples. Characters of
// classes are varied, so that generated secrets have a high entropy, as
// real ones do.
package regexsample

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
)

// Generate returns a string that pattern matches, trying a few contexts
// (alone, between spaces, in quotes) for patterns with boundaries.
func Generate(pattern string) (string, error) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return "", err
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return "", err
	}
	g := &generator{}
	var b strings.Builder
	g.walk(&b, re.Simplify())
	s := b.String()
	for _, ctx := range [][2]string{{"", ""}, {" ", " "}, {`"`, `"`}, {"=", "\n"}} {
		if c := ctx[0] + s + ctx[1]; compiled.MatchString(c) {
			return c, nil
		}
	}
	return "", fmt.Errorf("generated %q does not match", s)
}

type generator struct{ n int }

// pick chooses a varied member of a set of size n.
func (g *generator) pick(size int) int {
	g.n++
	return g.n * 7919 % size
}

func (g *generator) walk(b *strings.Builder, re *syntax.Regexp) {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			b.WriteRune(r)
		}
	case syntax.OpCharClass:
		var rs []rune
		for i := 0; i+1 < len(re.Rune) && len(rs) < 256; i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1] && len(rs) < 256; r++ {
				if r >= ' ' && r < 0x7f {
					rs = append(rs, r)
				}
			}
		}
		if len(rs) == 0 {
			rs = []rune{re.Rune[0]}
		}
		b.WriteRune(rs[g.pick(len(rs))])
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
		b.WriteByte(chars[g.pick(len(chars))])
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			g.walk(b, sub)
		}
	case syntax.OpAlternate:
		g.walk(b, re.Sub[0])
	case syntax.OpCapture:
		g.walk(b, re.Sub[0])
	case syntax.OpPlus:
		g.walk(b, re.Sub[0])
	case syntax.OpRepeat:
		for range re.Min {
			g.walk(b, re.Sub[0])
		}
	}
	// Star, quest, anchors, boundaries and empty matches add nothing.
}
