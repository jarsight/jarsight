package trackers

import "strings"

// signature is an Exodus code signature prepared for matching.
type signature struct {
	tracker *Tracker
	raw     string
	// body is the signature without its leading dot.
	body string
	// dotted is set for signatures starting with ".": they only match after
	// a dot, i.e. not at the start of the class name.
	dotted bool
}

// matcher finds the trackers whose code signatures appear in class names.
//
// Exodus applies each signature as an unanchored regular expression to the
// class names of the DEX files ("com.example.Foo"). In its database the
// signatures are package or class name prefixes ("com.appsflyer.",
// "com.facebook.appevents") and occasionally a ".ClassName" suffix, so the
// matcher looks for them at the start of each name segment. That gives the
// same results as Exodus for real class names, while looking up each class
// in a map of signature prefixes instead of trying every signature.
type matcher struct {
	// byPrefix indexes signatures by their first one or two complete
	// segments ("com.appsflyer", "io"...).
	byPrefix map[string][]signature
	// loose are signatures without a complete segment (".LigatusManager"),
	// checked with a substring search.
	loose []signature
}

func newMatcher(trackers []*Tracker) *matcher {
	m := &matcher{byPrefix: map[string][]signature{}}
	for _, t := range trackers {
		for _, raw := range t.CodeSignatures {
			s := signature{tracker: t, raw: raw, body: strings.TrimPrefix(raw, "."), dotted: strings.HasPrefix(raw, ".")}
			if key, ok := prefixKey(s.body); ok {
				m.byPrefix[key] = append(m.byPrefix[key], s)
			} else {
				m.loose = append(m.loose, s)
			}
		}
	}
	return m
}

// prefixKey returns the first two complete segments of s ("a.b" for
// "a.b.c" or "a.b."), the only complete segment ("a" for "a.b"), or false
// if s has no complete segment.
func prefixKey(s string) (string, bool) {
	first := strings.IndexByte(s, '.')
	if first <= 0 {
		return "", false
	}
	second := strings.IndexByte(s[first+1:], '.')
	if second < 0 {
		return s[:first], true
	}
	return s[:first+1+second], true
}

// match calls fn for every signature that matches the class name.
func (m *matcher) match(class string, fn func(signature)) {
	for i := 0; i < len(class); {
		rest := class[i:]
		first := strings.IndexByte(rest, '.')
		if first < 0 {
			break // the last segment is the simple class name
		}
		m.try(rest[:first], rest, i > 0, fn)
		if second := strings.IndexByte(rest[first+1:], '.'); second >= 0 {
			m.try(rest[:first+1+second], rest, i > 0, fn)
		}
		i += first + 1
	}
	for _, s := range m.loose {
		needle := s.body
		if s.dotted {
			needle = s.raw
		}
		if strings.Contains(class, needle) {
			fn(s)
		}
	}
}

func (m *matcher) try(key, rest string, afterDot bool, fn func(signature)) {
	for _, s := range m.byPrefix[key] {
		if (afterDot || !s.dotted) && strings.HasPrefix(rest, s.body) {
			fn(s)
		}
	}
}
