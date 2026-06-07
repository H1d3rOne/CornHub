package traffic

import (
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// normalized holds a de-obfuscated copy of a body alongside an offset table that
// maps each byte in the normalized text back to a byte offset in the original
// body. This lets detection match against canonical text (defeating common
// obfuscation) while still extracting snippets from the untouched original.
type normalized struct {
	text   string
	offset []int // offset[i] = byte index in the original body for normalized byte i
}

// zeroWidth reports whether r is a zero-width or invisible formatting rune
// commonly used to split trigger words (e.g. "ig\u200bnore").
func zeroWidth(r rune) bool {
	switch r {
	case '\u200b', // zero-width space
		'\u200c', // zero-width non-joiner
		'\u200d', // zero-width joiner
		'\u2060', // word joiner
		'\ufeff', // BOM / zero-width no-break space
		'\u00ad': // soft hyphen
		return true
	}
	return false
}

// normalizeBody produces a canonical form of body for detection:
//   - NFKC folds compatibility forms (full-width "Ｉｇｎｏｒｅ" -> "Ignore", etc.)
//   - zero-width / invisible runes are dropped
//   - runs of whitespace collapse to a single space
//
// The returned offset table maps normalized byte positions back to the original
// body so snippets can be taken from the real content. NFKC can expand a single
// rune into several; every output byte is attributed to the originating rune's
// start offset, which is sufficient for snippet windows.
func normalizeBody(body string) normalized {
	var b strings.Builder
	b.Grow(len(body))
	offsets := make([]int, 0, len(body))
	lastSpace := false

	for i, r := range body {
		if zeroWidth(r) {
			continue
		}
		if unicode.IsSpace(r) {
			if lastSpace {
				continue
			}
			lastSpace = true
			b.WriteByte(' ')
			offsets = append(offsets, i)
			continue
		}
		lastSpace = false
		// NFKC-normalize this single rune; the result may be multiple bytes,
		// all attributed to the rune's original start offset i.
		folded := norm.NFKC.String(string(r))
		for j := 0; j < len(folded); j++ {
			b.WriteByte(folded[j])
			offsets = append(offsets, i)
		}
	}
	// Sentinel so a match ending at the final byte can map its end offset.
	offsets = append(offsets, len(body))
	return normalized{text: b.String(), offset: offsets}
}

// origRange maps a [start,end) match range in normalized text back to a
// [start,end) byte range in the original body.
func (n normalized) origRange(start, end int) (int, int) {
	if start < 0 {
		start = 0
	}
	if end > len(n.offset)-1 {
		end = len(n.offset) - 1
	}
	if start >= len(n.offset) {
		return 0, 0
	}
	os := n.offset[start]
	oe := n.offset[end]
	if oe < os {
		oe = os
	}
	return os, oe
}
