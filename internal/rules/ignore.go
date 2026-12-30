package rules

import (
	"regexp"
	"strings"
)

var (
	reIgnoreDirective = regexp.MustCompile(`(?i)runcard-ignore\b(?:\s*(:|\()\s*([^\r\n)]*))?`)
	reRuleIDToken     = regexp.MustCompile(`(?i)\b[A-Z]+(?:-[A-Z0-9]+)+-\d+\b`)
)

type IgnoreDirective struct {
	All bool
	IDs map[string]struct{}
}

func (d IgnoreDirective) Matches(ruleID string) bool {
	if d.All {
		return true
	}
	if len(d.IDs) == 0 {
		return false
	}
	_, ok := d.IDs[strings.ToUpper(strings.TrimSpace(ruleID))]
	return ok
}

func (d IgnoreDirective) Empty() bool {
	return !d.All && len(d.IDs) == 0
}

// ParseIgnoreDirective parses runcard-ignore directives found strictly inside
// real comments (outside single-, double-, or backtick-quoted string literals).
func ParseIgnoreDirective(line string) IgnoreDirective {
	_, comments := SplitLineComments(line)
	if len(comments) == 0 {
		return IgnoreDirective{}
	}

	var merged IgnoreDirective
	for _, comment := range comments {
		matches := reIgnoreDirective.FindAllStringSubmatchIndex(comment, -1)
		for _, loc := range matches {
			hasScope := len(loc) >= 4 && loc[2] >= 0 && loc[3] >= 0

			if !hasScope {
				tail := cleanDirectiveTail(comment[loc[1]:])
				tokens := reRuleIDToken.FindAllString(tail, -1)
				if len(tokens) > 0 {
					merged = addIgnoreIDs(merged, tokens)
					continue
				}
				merged.All = true
				continue
			}

			rawList := ""
			if len(loc) >= 6 && loc[4] >= 0 && loc[5] >= 0 {
				rawList = comment[loc[4]:loc[5]]
			}
			rawList = cleanDirectiveTail(rawList)

			tokens := reRuleIDToken.FindAllString(rawList, -1)
			if len(tokens) > 0 {
				merged = addIgnoreIDs(merged, tokens)
				continue
			}
			if rawList == "" || rawList == "*" || strings.EqualFold(rawList, "all") {
				merged.All = true
			}
		}
	}
	return merged
}

func cleanDirectiveTail(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, "-->")
	s = strings.TrimSuffix(s, "*/")
	if idx := strings.Index(s, " --"); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

func addIgnoreIDs(d IgnoreDirective, tokens []string) IgnoreDirective {
	if d.IDs == nil {
		d.IDs = make(map[string]struct{}, len(tokens))
	}
	for _, tok := range tokens {
		d.IDs[strings.ToUpper(strings.TrimSpace(tok))] = struct{}{}
	}
	return d
}

// SplitLineComments splits a source line into non-comment code text and real
// comment spans, ignoring comment markers inside string literals, URL schemes
// (://), PHP/Rust attributes (#[...]), and JS/TS private fields (this.#secret).
func SplitLineComments(line string) (codeOnly string, comments []string) {
	var code strings.Builder
	code.Grow(len(line))

	inSingle := false
	inDouble := false
	inBacktick := false
	escaped := false

	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			code.WriteByte(ch)
			escaped = false
			continue
		}
		if inSingle {
			code.WriteByte(ch)
			switch ch {
			case '\\':
				escaped = true
			case '\'':
				inSingle = false
			}
			continue
		}
		if inDouble {
			code.WriteByte(ch)
			switch ch {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			}
			continue
		}
		if inBacktick {
			code.WriteByte(ch)
			if ch == '`' {
				inBacktick = false
			}
			continue
		}

		switch ch {
		case '\'':
			inSingle = true
			code.WriteByte(ch)
		case '"':
			inDouble = true
			code.WriteByte(ch)
		case '`':
			inBacktick = true
			code.WriteByte(ch)
		case '#':
			if i+1 < len(line) && line[i+1] == '[' {
				code.WriteByte(ch)
				continue
			}
			// Preserve JS/TS private field access (e.g. this.#secret, obj?.#token).
			if i > 0 && line[i-1] == '.' && i+1 < len(line) && isIdentStart(line[i+1]) {
				code.WriteByte(ch)
				continue
			}
			comments = append(comments, line[i:])
			return code.String(), comments
		case '/':
			if i+1 < len(line) && line[i+1] == '/' {
				if i > 0 && line[i-1] == ':' {
					code.WriteByte(ch)
					continue
				}
				comments = append(comments, line[i:])
				return code.String(), comments
			}
			if i+1 < len(line) && line[i+1] == '*' {
				end := strings.Index(line[i+2:], "*/")
				if end < 0 {
					comments = append(comments, line[i:])
					return code.String(), comments
				}
				comments = append(comments, line[i:i+2+end+2])
				code.WriteByte(' ')
				i += 2 + end + 1
				continue
			}
			code.WriteByte(ch)
		case '<':
			if strings.HasPrefix(line[i:], "<!--") {
				end := strings.Index(line[i+4:], "-->")
				if end < 0 {
					comments = append(comments, line[i:])
					return code.String(), comments
				}
				comments = append(comments, line[i:i+4+end+3])
				code.WriteByte(' ')
				i += 4 + end + 2
				continue
			}
			code.WriteByte(ch)
		default:
			code.WriteByte(ch)
		}
	}

	return code.String(), comments
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == '$'
}

// IsPureCommentLine reports whether a trimmed line contains only comment syntax
// (so Go pointer dereferences like *ptr = x and PHP attributes #[...] return false).
func IsPureCommentLine(trimmed string) bool {
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "*/") || strings.HasPrefix(trimmed, "* ") || trimmed == "*" {
		return true
	}
	codeOnly, comments := SplitLineComments(trimmed)
	return len(comments) > 0 && strings.TrimSpace(codeOnly) == ""
}