package secrets

// anchorIndex finds, in one pass over a string, the rules whose anchors
// it contains, so that only their regular expressions run. It is an
// Aho-Corasick automaton over the anchors. Matching is case-sensitive:
// rules that ignore case list the case variants of their anchors.
type anchorIndex struct {
	// delta is the transition table, 256 entries per state.
	delta []int32
	// out lists, for each state, the anchors ending there.
	out [][]anchorEnd
}

// anchorEnd is an anchor of a rule, by its length.
type anchorEnd struct{ rule, length int }

// maxHits bounds the anchor positions recorded per rule and string; past
// it, the rule's pattern runs on the whole string.
const maxHits = 1 << 16

// anchorScratch is reusable state for candidates, sized for a rule set.
type anchorScratch struct {
	seen []bool
	hits [][]int
	// many marks rules with more than maxHits positions.
	many []bool
}

func newAnchorScratch(rules int) *anchorScratch {
	return &anchorScratch{seen: make([]bool, rules), hits: make([][]int, rules), many: make([]bool, rules)}
}

func newAnchorIndex(rules []*rule) *anchorIndex {
	type node struct {
		next map[byte]int32
		fail int32
		out  []anchorEnd
	}
	nodes := []node{{next: map[byte]int32{}}}
	for i, r := range rules {
		for _, a := range r.Anchors {
			s := int32(0)
			for j := 0; j < len(a); j++ {
				c := a[j]
				n, ok := nodes[s].next[c]
				if !ok {
					n = int32(len(nodes)) // #nosec G115 -- bounded by the size of the rule files
					nodes = append(nodes, node{next: map[byte]int32{}})
					nodes[s].next[c] = n
				}
				s = n
			}
			nodes[s].out = append(nodes[s].out, anchorEnd{i, len(a)})
		}
	}

	// Breadth-first: failure links and the full transition table.
	idx := &anchorIndex{delta: make([]int32, 256*len(nodes)), out: make([][]anchorEnd, len(nodes))}
	queue := []int32{}
	for c := 0; c < 256; c++ {
		if n, ok := nodes[0].next[byte(c)]; ok {
			idx.delta[c] = n
			queue = append(queue, n)
		}
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		f := nodes[s].fail
		nodes[s].out = append(nodes[s].out, nodes[f].out...)
		for c := 0; c < 256; c++ {
			if n, ok := nodes[s].next[byte(c)]; ok {
				nodes[n].fail = idx.delta[int(f)*256+c]
				idx.delta[int(s)*256+c] = n
				queue = append(queue, n)
			} else {
				idx.delta[int(s)*256+c] = idx.delta[int(f)*256+c]
			}
		}
	}
	for i := range nodes {
		idx.out[i] = nodes[i].out
	}
	return idx
}

// candidates calls fn once for each rule with an anchor in s, in rule
// order, with the offsets where its anchors start (nil if there are more
// than maxHits). The offsets slice is only valid during the call.
func (idx *anchorIndex) candidates(s []byte, sc *anchorScratch, fn func(rule int, starts []int)) {
	found := false
	st := int32(0)
	for i, b := range s {
		st = idx.delta[int(st)*256+int(b)]
		for _, e := range idx.out[st] {
			found = true
			sc.seen[e.rule] = true
			if sc.many[e.rule] {
				continue
			}
			if len(sc.hits[e.rule]) == maxHits {
				sc.many[e.rule] = true
				continue
			}
			sc.hits[e.rule] = append(sc.hits[e.rule], i+1-e.length)
		}
	}
	if !found {
		return
	}
	// Report in rule order, for deterministic findings.
	for r, ok := range sc.seen {
		if !ok {
			continue
		}
		starts := sc.hits[r]
		if sc.many[r] {
			starts = nil
		}
		fn(r, starts)
		sc.seen[r], sc.many[r], sc.hits[r] = false, false, sc.hits[r][:0]
	}
}
