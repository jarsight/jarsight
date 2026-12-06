package main

import (
	"regexp/syntax"
	"unicode"
)

// maxPrefixes bounds how many literal prefixes a pattern may expand to.
const maxPrefixes = 32

// secretPrefixes returns the literal strings a match of capture group
// group (0: the whole pattern) must start with, case-sensitively, or nil
// if the group can start with anything. Small character classes and
// case-insensitive letters are expanded ("xox[bp]-" gives "xoxb-" and
// "xoxp-").
func secretPrefixes(re *syntax.Regexp, group int) []string {
	node := re
	if group > 0 {
		node = findCapture(re, group)
		if node == nil {
			return nil
		}
	}
	set, _ := prefixes(node)
	for _, s := range set {
		if s == "" {
			return nil
		}
	}
	return set
}

func findCapture(re *syntax.Regexp, group int) *syntax.Regexp {
	if re.Op == syntax.OpCapture && re.Cap == group {
		return re
	}
	for _, sub := range re.Sub {
		if c := findCapture(sub, group); c != nil {
			return c
		}
	}
	return nil
}

// prefixes returns the literal prefixes of re and whether they cover all
// of it (so that a following expression extends them).
func prefixes(re *syntax.Regexp) ([]string, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		set := []string{""}
		for _, r := range re.Rune {
			alts := []rune{r}
			if re.Flags&syntax.FoldCase != 0 && unicode.IsLetter(r) && r < unicode.MaxASCII {
				// Only ASCII foldings: "ſ" (U+017F) also folds to "s",
				// but no token is written with it.
				alts = []rune{unicode.ToLower(r), unicode.ToUpper(r)}
			}
			next := cross(set, runesAsStrings(alts))
			if next == nil {
				return set, false
			}
			set = next
		}
		return set, true
	case syntax.OpCharClass:
		var rs []rune
		for i := 0; i+1 < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				rs = append(rs, r)
				if len(rs) > 8 {
					return []string{""}, false
				}
			}
		}
		return runesAsStrings(rs), true
	case syntax.OpConcat:
		acc := []string{""}
		for _, sub := range re.Sub {
			set, complete := prefixes(sub)
			next := cross(acc, set)
			if next == nil {
				return acc, false
			}
			acc = next
			if !complete {
				return acc, false
			}
		}
		return acc, true
	case syntax.OpAlternate:
		var out []string
		complete := true
		for _, sub := range re.Sub {
			set, c := prefixes(sub)
			out = append(out, set...)
			complete = complete && c
		}
		if len(out) > maxPrefixes {
			return []string{""}, false
		}
		return out, complete
	case syntax.OpCapture:
		return prefixes(re.Sub[0])
	case syntax.OpBeginLine, syntax.OpBeginText, syntax.OpWordBoundary, syntax.OpNoWordBoundary, syntax.OpEmptyMatch:
		return []string{""}, true
	case syntax.OpPlus:
		set, _ := prefixes(re.Sub[0])
		return set, false
	case syntax.OpRepeat:
		if re.Min >= 1 {
			set, _ := prefixes(re.Sub[0])
			return set, false
		}
	}
	return []string{""}, false
}

// cross concatenates every string of a with every string of b, or returns
// nil if that gives too many strings.
func cross(a, b []string) []string {
	if len(a)*len(b) > maxPrefixes {
		return nil
	}
	out := make([]string, 0, len(a)*len(b))
	for _, x := range a {
		for _, y := range b {
			out = append(out, x+y)
		}
	}
	return out
}

func runesAsStrings(rs []rune) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = string(r)
	}
	return out
}
