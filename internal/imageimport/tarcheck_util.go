package imageimport

import (
	"fmt"
	"regexp"
	"strings"
)

// reDigest matches a content digest. It is tarcheck's own copy: the images.lock
// reader lives in internal/imagelock (the one-reader rule) and deliberately
// exports neither its regexes nor its renderer, so the tar-structure check
// carries the two tiny helpers it needs rather than widening that surface.
var reDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// jsonString renders s as a minimal, correct JSON string literal. Every field
// the renderers use this for is already value-validated to a safe charset
// (never requiring escapes) before rendering is reached; this still escapes
// defensively so a mismatch (rather than a malformed byte stream) is what a
// hostile value would produce.
func jsonString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}
