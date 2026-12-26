package rules

import "strings"

// MaskMatch redacts a matched secret string so raw secret material and suffixes
// never appear in findings, terminal logs, JSON snapshots, or HTML reports.
func MaskMatch(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "****"
	}

	if strings.Contains(trimmed, "PRIVATE KEY") {
		return "[PRIVATE KEY BLOCK]"
	}

	if scheme, rest, ok := strings.Cut(trimmed, "://"); ok {
		if _, afterAt, hasAt := strings.Cut(rest, "@"); hasAt {
			return scheme + "://****@" + afterAt
		}
		return "****"
	}

	if idx := strings.IndexAny(trimmed, "=:"); idx > 0 && idx < len(trimmed)-1 {
		key := strings.TrimSpace(trimmed[:idx])
		sep := trimmed[idx : idx+1]
		val := strings.TrimSpace(trimmed[idx+1:])
		val = trimWrappingQuotes(val)

		lowerKey := strings.ToLower(key)
		if strings.Contains(lowerKey, "pass") || strings.Contains(lowerKey, "secret") {
			return key + sep + "****"
		}
		return key + sep + maskToken(val)
	}

	return maskToken(trimWrappingQuotes(trimmed))
}

func maskToken(val string) string {
	v := strings.TrimSpace(val)
	if len(v) < 16 {
		return "****"
	}
	return v[:4] + "****"
}

func trimWrappingQuotes(s string) string {
	if len(s) >= 2 {
		first, last := s[0], s[len(s)-1]
		if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}