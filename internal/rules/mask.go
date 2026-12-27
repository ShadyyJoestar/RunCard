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

	schemeIdx := strings.Index(trimmed, "://")
	assignIdx := strings.IndexAny(trimmed, "=:")

	// Parse key=value / key: value assignments before URL schemes so credentials
	// containing embedded connection URIs redact cleanly without corrupting the key.
	if assignIdx > 0 && assignIdx < len(trimmed)-1 && (schemeIdx == -1 || assignIdx < schemeIdx) {
		key := strings.TrimSpace(trimmed[:assignIdx])
		sep := trimmed[assignIdx : assignIdx+1]
		val := trimWrappingQuotes(strings.TrimSpace(trimmed[assignIdx+1:]))

		lowerKey := strings.ToLower(key)
		if strings.Contains(lowerKey, "pass") || strings.Contains(lowerKey, "secret") || strings.Contains(lowerKey, "pwd") {
			return key + sep + "****"
		}
		if strings.Contains(val, "://") {
			return key + sep + maskURL(val)
		}
		return key + sep + maskToken(val)
	}

	unquoted := trimWrappingQuotes(trimmed)
	if strings.Contains(unquoted, "://") {
		return maskURL(unquoted)
	}

	return maskToken(unquoted)
}

func maskURL(raw string) string {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return "****"
	}

	authority := rest
	suffix := ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority = rest[:end]
		suffix = rest[end:]
	}

	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		return "****"
	}
	host := authority[at+1:]
	if qIdx := strings.IndexByte(suffix, '?'); qIdx >= 0 {
		suffix = suffix[:qIdx] + "?****"
	} else if hIdx := strings.IndexByte(suffix, '#'); hIdx >= 0 {
		suffix = suffix[:hIdx] + "#****"
	}
	return scheme + "://****@" + host + suffix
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