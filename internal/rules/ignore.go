package rules

import (
	"regexp"
	"strings"
)

var (
	reIgnoreDirective = regexp.MustCompile(`(?i)runcard-ignore\b(?:\s*:\s*([^\r\n]*))?`)
	reRuleIDToken     = regexp.MustCompile(`(?i)\b[A-Z]+-[A-Z0-9]+-\d+\b`)
)

type ignoreDirective struct {
	all bool
	ids map[string]struct{}
}

func (d ignoreDirective) matches(ruleID string) bool {
	if d.all {
		return true
	}
	_, ok := d.ids[strings.ToUpper(strings.TrimSpace(ruleID))]
	return ok
}

func (d ignoreDirective) empty() bool {
	return !d.all && len(d.ids) == 0
}

func parseIgnoreDirective(line string) ignoreDirective {
	loc := reIgnoreDirective.FindStringSubmatchIndex(line)
	if len(loc) < 2 {
		return ignoreDirective{}
	}
	if !hasCommentMarkerBefore(line[:loc[0]]) {
		return ignoreDirective{}
	}

	rawList := ""
	if len(loc) >= 4 && loc[2] >= 0 && loc[3] >= 0 {
		rawList = line[loc[2]:loc[3]]
	}

	for _, terminator := range []string{"*/", "-->", " --", "("} {
		if idx := strings.Index(rawList, terminator); idx >= 0 {
			rawList = rawList[:idx]
		}
	}
	rawList = strings.TrimSpace(rawList)
	if rawList == "" || rawList == "*" || strings.EqualFold(rawList, "all") {
		return ignoreDirective{all: true}
	}

	tokens := reRuleIDToken.FindAllString(rawList, -1)
	if len(tokens) == 0 {
		return ignoreDirective{}
	}

	ids := make(map[string]struct{}, len(tokens))
	for _, tok := range tokens {
		ids[strings.ToUpper(tok)] = struct{}{}
	}
	return ignoreDirective{ids: ids}
}

func hasCommentMarkerBefore(prefix string) bool {
	trimmed := strings.TrimSpace(prefix)
	if strings.HasPrefix(trimmed, "*") {
		return true
	}
	if strings.Contains(prefix, "#") || strings.Contains(prefix, "/*") || strings.Contains(prefix, "<!--") {
		return true
	}
	for i := 0; i < len(prefix)-1; i++ {
		if prefix[i] == '/' && prefix[i+1] == '/' {
			if i > 0 && prefix[i-1] == ':' {
				continue
			}
			return true
		}
	}
	return false
}

func isPureCommentLine(trimmed string) bool {
	if trimmed == "" {
		return false
	}
	switch {
	case strings.HasPrefix(trimmed, "//"),
		strings.HasPrefix(trimmed, "/*"),
		strings.HasPrefix(trimmed, "*/"),
		strings.HasPrefix(trimmed, "* "),
		trimmed == "*",
		strings.HasPrefix(trimmed, "<!--"):
		return true
	case strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "#["):
		return true
	default:
		return false
	}
}