package verifierreport

import (
	"slices"
	"strconv"
	"strings"
)

// LookupStatus is the outcome of a table-scoped key lookup.
type LookupStatus int

const (
	// LookupFound means the key occurs exactly once in its table, as a scalar.
	LookupFound LookupStatus = iota
	// LookupAbsent means the key does not occur in its table (it may occur in
	// another table, which does not count).
	LookupAbsent
	// LookupAmbiguous means the key occurs more than once in its table.
	LookupAmbiguous
	// LookupMalformed means the key occurs once but its value is not a scalar
	// this scanner understands.
	LookupMalformed
	// LookupBadSpec means the requested table could not be parsed. It is a
	// programming error in the caller, reported rather than panicked on.
	LookupBadSpec
)

// LookupKey returns the value of key from the named table of a TOML document
// as `containerd config dump` (or config.toml) renders it. table is a
// dotted path in either quote style, e.g. plugins.'io.containerd.cri.v1.images'.
//
// It is a deliberately small line scanner, not a TOML parser (no TOML
// dependency is wanted): it tracks the current [table] header and accepts the
// key ONLY from the expected table. That is mandatory rather than stylistic,
// because the dump spells bin_dir and max_concurrent_downloads in two tables
// each. A string value is returned unquoted; any other scalar as its token.
//
// The document text is never included in any return value other than the one
// requested scalar.
func LookupKey(doc, table, key string) (string, LookupStatus) {
	want, rest, ok := scanKeyPath(table, 0)
	if !ok || strings.TrimSpace(rest) != "" || len(want) == 0 {
		return "", LookupBadSpec
	}

	var (
		cur      []string // current table path; nil before any header
		curValid = true   // false after an array-of-tables or unparseable header
		hits     int
		value    string
		malform  bool
	)
	lines := strings.Split(doc, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(strings.TrimSuffix(lines[i], "\r"))
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] == '[' {
			cur, curValid = parseHeader(line)
			continue
		}
		name, rest, ok := scanKeyPath(line, '=')
		if !ok || len(rest) == 0 || rest[0] != '=' {
			// Not a key line this scanner understands. It cannot be skipped
			// safely if it opened a multi-line value, but without an '=' it
			// cannot have.
			continue
		}
		raw := strings.TrimSpace(rest[1:])
		scalar, isScalar, consumed := scanValue(raw, lines, i)
		i += consumed
		if !curValid || !slices.Equal(cur, want) || len(name) != 1 || name[0] != key {
			continue
		}
		hits++
		value, malform = scalar, !isScalar
	}

	switch {
	case hits == 0:
		return "", LookupAbsent
	case hits > 1:
		return "", LookupAmbiguous
	case malform:
		return "", LookupMalformed
	}
	return value, LookupFound
}

// parseHeader parses a "[a.b]" line. An array of tables "[[a.b]]" or a header
// that does not parse yields valid=false: keys under it belong to no table the
// caller can name, so they must not be attributed to the previous one.
func parseHeader(line string) (path []string, valid bool) {
	if strings.HasPrefix(line, "[[") {
		return nil, false
	}
	p, rest, ok := scanKeyPath(line[1:], ']')
	if !ok || len(rest) == 0 || rest[0] != ']' {
		return nil, false
	}
	tail := strings.TrimSpace(rest[1:])
	if tail != "" && tail[0] != '#' {
		return nil, false
	}
	return p, true
}

// scanKeyPath scans a possibly dotted key path ("a.'b.c'.d") from the start of
// s up to, but not including, the first term byte outside quotes (term 0 means
// the end of s). It returns the unquoted segments and the remainder starting at
// the terminator. Bare segments are limited to the TOML bare-key alphabet.
func scanKeyPath(s string, term byte) (segs []string, rest string, ok bool) {
	i := 0
	for {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			return segs, "", term == 0 && len(segs) > 0
		}
		var seg string
		switch s[i] {
		case '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return nil, "", false
			}
			seg = s[i+1 : i+1+j]
			i += j + 2
		case '"':
			end, ok := closingDoubleQuote(s, i)
			if !ok {
				return nil, "", false
			}
			u, err := strconv.Unquote(s[i : end+1])
			if err != nil {
				return nil, "", false
			}
			seg = u
			i = end + 1
		default:
			j := i
			for j < len(s) && isBare(s[j]) {
				j++
			}
			if j == i {
				return nil, "", false
			}
			seg = s[i:j]
			i = j
		}
		segs = append(segs, seg)
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		switch {
		case i >= len(s):
			return segs, "", term == 0
		case s[i] == '.':
			i++
		case term != 0 && s[i] == term:
			return segs, s[i:], true
		default:
			return nil, "", false
		}
	}
}

func isBare(c byte) bool {
	return c == '_' || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// closingDoubleQuote returns the index of the unescaped '"' closing the string
// that opens at s[start].
func closingDoubleQuote(s string, start int) (int, bool) {
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i, true
		}
	}
	return 0, false
}

// scanValue reads the value that follows '=' on lines[at]. It returns the
// scalar text, whether the value is a scalar this scanner understands, and how
// many FOLLOWING lines the value consumed (multi-line strings and arrays), so
// that text inside a value is never mistaken for a header or a key.
func scanValue(raw string, lines []string, at int) (val string, scalar bool, consumed int) {
	switch {
	case strings.HasPrefix(raw, `"""`), strings.HasPrefix(raw, `'''`):
		delim := raw[:3]
		if strings.Contains(raw[3:], delim) {
			return "", false, 0
		}
		for j := at + 1; j < len(lines); j++ {
			if strings.Contains(lines[j], delim) {
				return "", false, j - at
			}
		}
		return "", false, len(lines) - 1 - at
	case raw != "" && raw[0] == '\'':
		j := strings.IndexByte(raw[1:], '\'')
		if j < 0 || !onlyTrailing(raw[j+2:]) {
			return "", false, 0
		}
		return raw[1 : 1+j], true, 0
	case raw != "" && raw[0] == '"':
		end, ok := closingDoubleQuote(raw, 0)
		if !ok || !onlyTrailing(raw[end+1:]) {
			return "", false, 0
		}
		u, err := strconv.Unquote(raw[:end+1])
		if err != nil {
			return "", false, 0
		}
		return u, true, 0
	case raw != "" && (raw[0] == '[' || raw[0] == '{'):
		return "", false, bracketSpan(raw, lines, at)
	}
	tok := raw
	if j := strings.IndexAny(tok, " \t#"); j >= 0 {
		if !onlyTrailing(tok[j:]) {
			return "", false, 0
		}
		tok = tok[:j]
	}
	if tok == "" {
		return "", false, 0
	}
	for i := 0; i < len(tok); i++ {
		if !isBare(tok[i]) && tok[i] != '.' && tok[i] != '+' {
			return "", false, 0
		}
	}
	return tok, true, 0
}

// onlyTrailing reports whether s is empty, whitespace, or a comment.
func onlyTrailing(s string) bool {
	s = strings.TrimSpace(s)
	return s == "" || s[0] == '#'
}

// bracketSpan returns how many lines after lines[at] an array or inline table
// that opens in raw extends over, counting brackets outside quoted strings.
func bracketSpan(raw string, lines []string, at int) int {
	depth := 0
	count := func(s string) {
		var q byte
		for i := 0; i < len(s); i++ {
			c := s[i]
			switch {
			case q != 0:
				if c == '\\' && q == '"' {
					i++
				} else if c == q {
					q = 0
				}
			case c == '"' || c == '\'':
				q = c
			case c == '#':
				return
			case c == '[' || c == '{':
				depth++
			case c == ']' || c == '}':
				depth--
			}
		}
	}
	count(raw)
	j := at
	for depth > 0 && j+1 < len(lines) {
		j++
		count(lines[j])
	}
	return j - at
}

// RootArrayContains reports whether the top-level (before any table header)
// array named key contains needle as a quoted string member. It exists because
// LookupKey is a scalar, table-scoped lookup and deliberately cannot address the
// root table or arrays; this helper is the separate, narrow path for the one
// root array the report reads (disabled_plugins). Both quote styles are
// accepted and the array may span lines. LookupFound means the key occurs once
// as an array and the bool is the answer; any other status carries false and
// must be rendered as doubt, never as "not contained".
func RootArrayContains(doc, key, needle string) (bool, LookupStatus) {
	var (
		hits    int
		members []string
		malform bool
	)
	lines := strings.Split(doc, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(strings.TrimSuffix(lines[i], "\r"))
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] == '[' {
			break // the root table ends at the first header
		}
		name, rest, ok := scanKeyPath(line, '=')
		if !ok || len(rest) == 0 || rest[0] != '=' {
			continue
		}
		raw := strings.TrimSpace(rest[1:])
		_, _, consumed := scanValue(raw, lines, i)
		span := append([]string{raw}, lines[i+1:i+consumed+1]...)
		i += consumed
		if len(name) != 1 || name[0] != key {
			continue
		}
		hits++
		if raw == "" || raw[0] != '[' {
			malform = true
			continue
		}
		var m []string
		m, malform = arrayStrings(strings.Join(span, "\n"))
		members = m
	}
	switch {
	case hits == 0:
		return false, LookupAbsent
	case hits > 1:
		return false, LookupAmbiguous
	case malform:
		return false, LookupMalformed
	}
	return slices.Contains(members, needle), LookupFound
}

// arrayStrings extracts the quoted string members of one array literal that
// starts at s[0]=='['. It reports malformed for an unterminated string, an
// unterminated array, or a member that is not a string.
func arrayStrings(s string) (out []string, malformed bool) {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case '[':
			depth++
			if depth > 1 {
				return nil, true
			}
		case ']':
			depth--
			if depth == 0 {
				return out, false
			}
		case '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return nil, true
			}
			out = append(out, s[i+1:i+1+j])
			i += j + 1
		case '"':
			end, ok := closingDoubleQuote(s, i)
			if !ok {
				return nil, true
			}
			u, err := strconv.Unquote(s[i : end+1])
			if err != nil {
				return nil, true
			}
			out = append(out, u)
			i = end
		case ',', ' ', '\t', '\n', '\r':
		default:
			return nil, true
		}
	}
	return nil, true
}
