package scan

// matcher is an ASCII-case-folded Aho-Corasick automaton compiled down to a
// dense DFA with byte-equivalence-class compression: unused bytes collapse to
// class 0 and uppercase ASCII folds into lowercase in the lookup table, giving
// one branchless table lookup per input byte with a compact transition table.
type matcher struct {
	class  [256]uint8
	stride int
	// next is the flattened transition table: next[state*stride + class[byte]].
	next []int32
	// emit[state] lists the pattern ids that end at this state (suffix
	// outputs already merged in, so a state's list is complete).
	emit [][]int32
}

func foldByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// newMatcher compiles patterns into the automaton. Empty patterns are ignored;
// pattern ids are the indexes into the supplied slice.
func newMatcher(patterns []string) *matcher {
	var class [256]uint8
	nextClass := uint8(1)
	for _, pattern := range patterns {
		for i := 0; i < len(pattern); i++ {
			c := foldByte(pattern[i])
			if class[c] == 0 {
				class[c] = nextClass
				nextClass++
			}
		}
	}
	for c := byte('A'); c <= 'Z'; c++ {
		class[c] = class[c+('a'-'A')]
	}
	stride := int(nextClass)

	type node struct {
		next []int32
		emit []int32
		fail int32
	}
	newNode := func() node {
		n := node{next: make([]int32, stride)}
		for i := range n.next {
			n.next[i] = -1
		}
		return n
	}
	nodes := []node{newNode()}

	for id, pattern := range patterns {
		if pattern == "" {
			continue
		}
		cur := int32(0)
		for i := 0; i < len(pattern); i++ {
			c := class[pattern[i]]
			if nodes[cur].next[c] < 0 {
				nodes = append(nodes, newNode())
				nodes[cur].next[c] = int32(len(nodes) - 1)
			}
			cur = nodes[cur].next[c]
		}
		nodes[cur].emit = append(nodes[cur].emit, int32(id))
	}

	// Breadth-first pass: resolve fail links, merge suffix outputs, and turn
	// the goto function into a total transition function.
	queue := make([]int32, 0, len(nodes))
	for c := 0; c < stride; c++ {
		child := nodes[0].next[c]
		if child < 0 {
			nodes[0].next[c] = 0
			continue
		}
		nodes[child].fail = 0
		queue = append(queue, child)
	}
	for i := 0; i < len(queue); i++ {
		u := queue[i]
		if suffix := nodes[nodes[u].fail].emit; len(suffix) > 0 {
			merged := make([]int32, 0, len(nodes[u].emit)+len(suffix))
			merged = append(merged, nodes[u].emit...)
			merged = append(merged, suffix...)
			nodes[u].emit = merged
		}
		for c := 0; c < stride; c++ {
			child := nodes[u].next[c]
			fallback := nodes[nodes[u].fail].next[c]
			if child < 0 {
				nodes[u].next[c] = fallback
				continue
			}
			nodes[child].fail = fallback
			queue = append(queue, child)
		}
	}

	m := &matcher{
		class:  class,
		stride: stride,
		next:   make([]int32, len(nodes)*stride),
		emit:   make([][]int32, len(nodes)),
	}
	for i := range nodes {
		copy(m.next[i*stride:(i+1)*stride], nodes[i].next)
		m.emit[i] = nodes[i].emit
	}
	return m
}

// scan marks hit[id] for every pattern id that occurs in text.
func (m *matcher) scan(text string, hit []bool) {
	class := &m.class
	stride := m.stride
	next := m.next
	emit := m.emit
	state := int32(0)
	for i := 0; i < len(text); i++ {
		state = next[int(state)*stride+int(class[text[i]])]
		if hits := emit[state]; len(hits) != 0 {
			for _, id := range hits {
				hit[id] = true
			}
		}
	}
}

// containsAny reports whether any compiled pattern occurs in text.
func (m *matcher) containsAny(text string) bool {
	if m == nil {
		return false
	}
	class := &m.class
	stride := m.stride
	next := m.next
	emit := m.emit
	state := int32(0)
	for i := 0; i < len(text); i++ {
		state = next[int(state)*stride+int(class[text[i]])]
		if len(emit[state]) != 0 {
			return true
		}
	}
	return false
}

// KeywordMatcher is an exported ASCII-case-insensitive Aho-Corasick automaton
// for multi-pattern substring prefiltering and stopword matching.
type KeywordMatcher struct {
	m        *matcher
	patterns int
}

// NewKeywordMatcher compiles non-empty patterns into a dense DFA. It returns
// nil when patterns contains no non-empty string.
func NewKeywordMatcher(patterns []string) *KeywordMatcher {
	hasNonEmpty := false
	for _, p := range patterns {
		if p != "" {
			hasNonEmpty = true
			break
		}
	}
	if !hasNonEmpty {
		return nil
	}
	return &KeywordMatcher{m: newMatcher(patterns), patterns: len(patterns)}
}

// PatternCount returns the number of pattern slots in the matcher.
func (km *KeywordMatcher) PatternCount() int {
	if km == nil {
		return 0
	}
	return km.patterns
}

// ContainsAny reports whether any compiled pattern appears in text.
func (km *KeywordMatcher) ContainsAny(text string) bool {
	if km == nil {
		return false
	}
	return km.m.containsAny(text)
}

// Scan marks hit[id] for every pattern id that appears in text.
func (km *KeywordMatcher) Scan(text string, hit []bool) {
	if km == nil {
		return
	}
	km.m.scan(text, hit)
}
