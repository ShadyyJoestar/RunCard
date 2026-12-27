package scanner

import (
	"regexp"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/model"
	"github.com/ShadyyJoestar/RunCard/internal/rules"
)

var (
	rePrivateKeyBlock = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reMaskedToken     = regexp.MustCompile(`^[^\s=:]{4}\*{4}$`)
	reMaskedAssign    = regexp.MustCompile(`^([^=:]+)[:=]((?:[^\s]{4})?\*{4})$`)
	reMaskedURL       = regexp.MustCompile(`^(?:[^=:\s]+[:=])?[a-zA-Z][a-zA-Z0-9+.-]*://\*{4}@[^/?#\s]+(?:/[^?#\s]*)?(?:\?\*{4})?(?:#\*{4})?$`)
)

// RedactFindings applies defense-in-depth redaction across all findings so raw
// secret values or private key blocks never reach terminal, JSON, or HTML outputs.
func RedactFindings(findings []model.Finding) []model.Finding {
	out := make([]model.Finding, len(findings))
	for i, f := range findings {
		if f.MatchMasked != "" {
			if !isAlreadyMasked(f.MatchMasked) {
				f.MatchMasked = rules.MaskMatch(f.MatchMasked)
			}
		}
		if f.Title != "" && strings.Contains(f.Title, "PRIVATE KEY") {
			f.Title = rePrivateKeyBlock.ReplaceAllString(f.Title, "[PRIVATE KEY BLOCK]")
		}
		if f.Message != "" && strings.Contains(f.Message, "PRIVATE KEY") {
			f.Message = rePrivateKeyBlock.ReplaceAllString(f.Message, "[PRIVATE KEY BLOCK]")
		}
		if f.Category == model.CatSecret && strings.TrimSpace(f.MatchMasked) == "" {
			f.MatchMasked = "****"
		}
		out[i] = f
	}
	return out
}

func isAlreadyMasked(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "[PRIVATE KEY BLOCK]" || trimmed == "****" {
		return true
	}
	if reMaskedToken.MatchString(trimmed) || reMaskedURL.MatchString(trimmed) {
		return true
	}
	if m := reMaskedAssign.FindStringSubmatch(trimmed); len(m) == 3 {
		lowerKey := strings.ToLower(strings.TrimSpace(m[1]))
		val := m[2]
		if strings.Contains(lowerKey, "pass") || strings.Contains(lowerKey, "secret") || strings.Contains(lowerKey, "pwd") {
			return val == "****"
		}
		return true
	}
	return false
}