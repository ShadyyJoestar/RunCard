package scanner

import (
	"bufio"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/model"
	"github.com/ShadyyJoestar/RunCard/internal/rules"
)

const (
	entropyRuleID        = "SEC-ENT-001"
	minEntropyTokenLen   = 20
	defaultEntropyThresh = 4.2
)

var (
	reSecretAssign = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:api[_-]?key|access[_-]?key|client[_-]?secret|auth[_-]?token|jwt[_-]?secret|webhook[_-]?secret|session[_-]?secret|signing[_-]?key|encryption[_-]?key|private[_-]?key|master[_-]?key|secret|token|password|passwd|pwd|credential|app[_-]?key)[a-z0-9_.-]*)\s*[:=]\s*(?:"([^"\r\n]{20,256})"|'([^'\r\n]{20,256})'|([A-Za-z0-9+/=_\-.:~]{20,256}))`)
	reUUID         = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

	entropyScanExts = map[string]struct{}{
		".js": {}, ".jsx": {}, ".ts": {}, ".tsx": {}, ".mjs": {}, ".cjs": {},
		".vue": {}, ".svelte": {}, ".py": {}, ".php": {}, ".phtml": {}, ".go": {},
		".json": {}, ".yaml": {}, ".yml": {}, ".toml": {}, ".ini": {},
		".conf": {}, ".cfg": {}, ".properties": {}, ".sh": {}, ".ps1": {},
	}
)

type entropyResult struct {
	findings       []model.Finding
	ignoredMatches int
}

func scanEntropyDir(
	absRoot string,
	cfg config.Config,
	includeTests bool,
	secretLines map[string]struct{},
	disabled map[string]struct{},
) entropyResult {
	res := entropyResult{
		findings: make([]model.Finding, 0),
	}
	if _, skip := disabled[entropyRuleID]; skip {
		return res
	}

	threshold := cfg.Scanner.EntropyThreshold
	if threshold <= 0 {
		threshold = defaultEntropyThresh
	}
	ignoreSet := buildIgnoreSet(cfg.IgnorePaths)
	maxBytes := resolveMaxBytes(cfg.Scanner.MaxFileSizeKB)

	_ = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil || d == nil || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		rel, relErr := filepath.Rel(absRoot, path)
		if relErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)

		if d.IsDir() {
			if relSlash != "." {
				if _, skip := ignoreSet[d.Name()]; skip {
					return filepath.SkipDir
				}
				if _, skip := ignoreSet[relSlash]; skip {
					return filepath.SkipDir
				}
			}
			return nil
		}

		if shouldSkipFile(relSlash, includeTests) || !isEntropyScannableFile(relSlash) {
			return nil
		}
		fInfo, statErr := d.Info()
		if statErr != nil || fInfo.Size() > maxBytes {
			return nil
		}

		findings, ignored := scanEntropyFile(path, relSlash, threshold, secretLines)
		res.findings = append(res.findings, findings...)
		res.ignoredMatches += ignored
		return nil
	})
	return res
}

func scanEntropyFile(
	absPath string,
	relSlash string,
	threshold float64,
	secretLines map[string]struct{},
) ([]model.Finding, int) {
	info, err := os.Lstat(absPath)
	if err != nil || !info.Mode().IsRegular() {
		return nil, 0
	}
	f, err := os.Open(absPath)
	if err != nil {
		return nil, 0
	}
	defer f.Close()

	if isBin, err := isBinaryFile(f); err != nil || isBin {
		return nil, 0
	}

	findings := make([]model.Finding, 0)
	ignoredCount := 0
	prevIgnore := ignoreDirective{}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), maxScannerLineBytes)
	lineNum := 0

	for sc.Scan() {
		lineNum++
		line := sc.Text()
		if lineNum == 1 {
			line = strings.TrimPrefix(line, "\ufeff")
		}

		trimmed := strings.TrimSpace(line)
		lineIgnore := parseIgnoreDirective(line)
		pureComment := isPureCommentLine(trimmed)

		matches := reSecretAssign.FindAllStringSubmatch(line, -1)
		for _, m := range matches {
			key := strings.TrimSpace(m[1])
			val := m[2]
			if val == "" {
				val = m[3]
			}
			if val == "" {
				val = strings.TrimRight(m[4], ",;)")
			}
			val = strings.TrimSpace(val)

			if !isEntropyCandidate(val) {
				continue
			}

			ent := shannonEntropy(val)
			if ent < threshold {
				continue
			}

			// Avoid double-reporting lines already flagged by a YAML secret rule.
			if _, exists := secretLines[lineLocationKey(relSlash, lineNum)]; exists {
				break
			}

			if lineIgnore.Matches(entropyRuleID) || prevIgnore.Matches(entropyRuleID) {
				ignoredCount++
				continue
			}

			masked := rules.MaskMatch(key + "=" + val)
			findings = append(findings, model.Finding{
				ID:          entropyRuleID,
				Category:    model.CatSecret,
				Ecosystem:   model.EcoCommon,
				Severity:    model.SevWarn,
				Status:      model.StatusWarn,
				Title:       "High-entropy credential-like value detected",
				Message:     fmt.Sprintf("Assigned value for '%s' has Shannon entropy %.2f (threshold %.2f), which may indicate a hardcoded secret.", key, ent, threshold),
				Fix:         "Move the credential to an untracked .env file or secret manager. If this is harmless non-secret data, add a 'runcard-ignore: SEC-ENT-001' comment.",
				File:        relSlash,
				Line:        lineNum,
				MatchMasked: masked,
				Source:      "yaml-rule",
			})
			break
		}

		if pureComment && !lineIgnore.Empty() {
			prevIgnore = lineIgnore
		} else {
			prevIgnore = ignoreDirective{}
		}
	}
	if err := sc.Err(); err != nil {
		return findings, ignoredCount
	}
	return findings, ignoredCount
}

func isEntropyScannableFile(relSlash string) bool {
	base := strings.ToLower(filepath.Base(relSlash))

	// Example environment templates are commonly committed with generated dummy
	// values. Do not apply the generic entropy heuristic to them: it cannot tell
	// a random placeholder from a real credential. High-confidence YAML rules
	// (provider token formats, private-key headers, credential URLs) still scan
	// these files through the declarative rule engine.
	if isExampleEnvFile(base) {
		return false
	}

	_, ok := entropyScanExts[strings.ToLower(filepath.Ext(base))]
	return ok
}

func isEntropyCandidate(val string) bool {
	if len(val) < minEntropyTokenLen || strings.ContainsAny(val, " \t") {
		return false
	}
	if reUUID.MatchString(val) {
		return false
	}

	lower := strings.ToLower(val)
	if (strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")) && !strings.Contains(lower, "@") {
		return false
	}

	placeholders := []string{
		"your_", "your-", "example", "placeholder", "changeme", "replace_me",
		"dummy", "sample", "fake_", "todo", "xxxx", "process.env",
		"os.getenv", "import.meta", "getenv(", "env(", "${", "{{", "<<",
	}
	for _, p := range placeholders {
		if strings.Contains(lower, p) {
			return false
		}
	}

	var hasLower, hasUpper, hasDigit, hasSymbol bool
	for _, r := range val {
		switch {
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	classes := 0
	for _, flag := range []bool{hasLower, hasUpper, hasDigit, hasSymbol} {
		if flag {
			classes++
		}
	}
	return classes >= 2
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := make(map[byte]int)
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	length := float64(len(s))
	entropy := 0.0
	for _, c := range counts {
		p := float64(c) / length
		entropy -= p * math.Log2(p)
	}
	return entropy
}
