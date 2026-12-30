package rules

import (
	"bufio"
	"bytes"
	"cmp"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/model"
)

const (
	defaultMaxFileSizeKB = 1024
	binaryProbeBytes     = 512
	maxScannerLineBytes  = 1024 * 1024
)

var (
	defaultSkipDirs = []string{
		"node_modules",
		"vendor",
		".git",
		".venv",
		"venv",
		"__pycache__",
		"dist",
		"build",
		".next",
		"out",
		".turbo",
		".nuxt",
		".svelte-kit",
		".output",
		".vercel",
		".cache",
		"coverage",
		"testdata/fixtures",
	}

	skippedLockfiles = map[string]struct{}{
		"package-lock.json": {},
		"pnpm-lock.yaml":    {},
		"yarn.lock":         {},
		"bun.lock":          {},
		"bun.lockb":         {},
		"composer.lock":     {},
		"go.sum":            {},
		"poetry.lock":       {},
		"uv.lock":           {},
		"pipfile.lock":      {},
	}

	skippedBinaryExts = map[string]struct{}{
		".png": {}, ".jpg": {}, ".jpeg": {}, ".gif": {}, ".webp": {}, ".ico": {}, ".svg": {},
		".woff": {}, ".woff2": {}, ".ttf": {}, ".eot": {}, ".otf": {},
		".pdf": {}, ".zip": {}, ".tar": {}, ".gz": {}, ".7z": {},
		".exe": {}, ".dll": {}, ".so": {}, ".dylib": {}, ".bin": {},
		".mp3": {}, ".mp4": {}, ".mov": {}, ".wav": {}, ".map": {},
	}
)

type Engine struct {
	rules []CompiledRule
}

func NewEngine(compiled []CompiledRule) *Engine {
	copied := make([]CompiledRule, len(compiled))
	copy(copied, compiled)
	return &Engine{rules: copied}
}

func (e *Engine) RuleCount() int {
	return len(e.rules)
}

func (e *Engine) Rules() []Rule {
	out := make([]Rule, len(e.rules))
	for i, cr := range e.rules {
		out[i] = cr.Rule
	}
	return out
}

func (e *Engine) ScanDir(rootDir string, opts ScanOptions) (ScanResult, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return ScanResult{}, fmt.Errorf("resolve scan directory: %w", err)
	}
	info, err := os.Stat(absRoot)
	if err != nil {
		return ScanResult{}, fmt.Errorf("inspect scan directory: %w", err)
	}
	if !info.IsDir() {
		return ScanResult{}, fmt.Errorf("scan target is not a directory: %s", absRoot)
	}

	ignoreSet := buildIgnoreSet(opts.IgnorePaths)
	ecoFilter := buildEcosystemFilter(opts.Ecosystems)
	maxBytes := resolveMaxBytes(opts.MaxFileSizeKB)

	result := ScanResult{
		Findings: make([]model.Finding, 0),
	}

	walkErr := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil || d == nil {
			if rel, relErr := filepath.Rel(absRoot, path); relErr == nil {
				relSlash := filepath.ToSlash(rel)
				result.Stats.FilesSkipped++
				result.Stats.SkippedPaths = append(result.Stats.SkippedPaths, relSlash)
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			rel, relErr := filepath.Rel(absRoot, path)
			if relErr == nil {
				relSlash := filepath.ToSlash(rel)
				result.Stats.FilesSkipped++
				result.Stats.SkippedPaths = append(result.Stats.SkippedPaths, relSlash)
			}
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

		if shouldSkipFile(relSlash, opts.IncludeTests) {
			result.Stats.FilesSkipped++
			result.Stats.SkippedPaths = append(result.Stats.SkippedPaths, relSlash)
			return nil
		}

		fInfo, statErr := d.Info()
		if statErr != nil || fInfo.Size() > maxBytes {
			result.Stats.FilesSkipped++
			result.Stats.SkippedPaths = append(result.Stats.SkippedPaths, relSlash)
			return nil
		}

		findings, ignored, scanned, scanErr := e.scanSingleFile(path, relSlash, ecoFilter)
		if scanErr != nil {
			result.Stats.FilesSkipped++
			result.Stats.SkippedPaths = append(result.Stats.SkippedPaths, relSlash)
			return nil
		}
		if !scanned {
			result.Stats.FilesSkipped++
			result.Stats.SkippedPaths = append(result.Stats.SkippedPaths, relSlash)
			return nil
		}
		result.Stats.FilesScanned++
		result.Stats.ScannedPaths = append(result.Stats.ScannedPaths, relSlash)
		result.Stats.IgnoredMatches += ignored
		result.Findings = append(result.Findings, findings...)
		return nil
	})
	if walkErr != nil {
		return result, fmt.Errorf("walk directory %s: %w", absRoot, walkErr)
	}

	sortScanFindings(result.Findings)
	return result, nil
}

func (e *Engine) ScanFile(absPath, relSlash string, opts ScanOptions) (ScanResult, error) {
	result := ScanResult{
		Findings: make([]model.Finding, 0),
	}
	if relSlash == "" {
		relSlash = filepath.ToSlash(filepath.Base(absPath))
	} else {
		relSlash = filepath.ToSlash(relSlash)
	}

	if shouldSkipFile(relSlash, opts.IncludeTests) {
		result.Stats.FilesSkipped = 1
		result.Stats.SkippedPaths = []string{relSlash}
		return result, nil
	}

	fInfo, err := os.Stat(absPath)
	if err != nil {
		return result, fmt.Errorf("stat %s: %w", absPath, err)
	}
	if fInfo.Size() > resolveMaxBytes(opts.MaxFileSizeKB) {
		result.Stats.FilesSkipped = 1
		result.Stats.SkippedPaths = []string{relSlash}
		return result, nil
	}

	ecoFilter := buildEcosystemFilter(opts.Ecosystems)
	findings, ignored, scanned, err := e.scanSingleFile(absPath, relSlash, ecoFilter)
	if err != nil {
		return result, err
	}
	if !scanned {
		result.Stats.FilesSkipped = 1
		result.Stats.SkippedPaths = []string{relSlash}
		return result, nil
	}
	result.Stats.FilesScanned = 1
	result.Stats.ScannedPaths = []string{relSlash}
	result.Stats.IgnoredMatches = ignored
	result.Findings = findings
	return result, nil
}

func (e *Engine) scanSingleFile(
	absPath string,
	relSlash string,
	ecoFilter map[model.Ecosystem]struct{},
) ([]model.Finding, int, bool, error) {
	applicable := e.rulesForFile(relSlash, ecoFilter)
	if len(applicable) == 0 {
		return nil, 0, false, nil
	}

	info, err := os.Lstat(absPath)
	if err != nil {
		return nil, 0, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, false, nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return nil, 0, false, err
	}
	defer f.Close()

	isBin, err := isBinaryFile(f)
	if err != nil || isBin {
		return nil, 0, false, err
	}

	findings := make([]model.Finding, 0)
	ignoredCount := 0
	prevIgnore := IgnoreDirective{}

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), maxScannerLineBytes)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		if lineNum == 1 {
			line = strings.TrimPrefix(line, "\ufeff")
		}

		trimmed := strings.TrimSpace(line)
		codeOnly, comments := SplitLineComments(line)
		lineIgnore := ParseIgnoreDirective(line)
		pureComment := IsPureCommentLine(trimmed)

		for _, cr := range applicable {
			if pureComment && cr.Rule.Category != model.CatSecret {
				continue
			}

			scanTarget := line
			if cr.Rule.Category != model.CatSecret {
				scanTarget = codeOnly
			}

			match := cr.PatternRe.FindString(scanTarget)
			if match == "" {
				continue
			}
			if cr.ExcludeRe != nil {
				excludeTarget := codeOnly
				if pureComment || !cr.PatternRe.MatchString(codeOnly) {
					for _, c := range comments {
						if cr.PatternRe.MatchString(c) {
							excludeTarget = c
							break
						}
					}
				}
				if cr.ExcludeRe.MatchString(excludeTarget) {
					continue
				}
			}
			if lineIgnore.Matches(cr.Rule.ID) || prevIgnore.Matches(cr.Rule.ID) {
				ignoredCount++
				continue
			}

			masked := ""
			if cr.Mask {
				masked = MaskMatch(match)
			}

			findings = append(findings, model.Finding{
				ID:          cr.Rule.ID,
				Category:    cr.Rule.Category,
				Ecosystem:   cr.Rule.Ecosystem,
				Severity:    cr.Rule.Severity,
				Status:      severityToStatus(cr.Rule.Severity),
				Title:       cr.Rule.Title,
				Message:     cr.Rule.Message,
				Fix:         cr.Rule.Fix,
				File:        relSlash,
				Line:        lineNum,
				MatchMasked: masked,
				Source:      "yaml-rule",
			})
		}

		if pureComment && !lineIgnore.Empty() {
			prevIgnore = lineIgnore
		} else {
			prevIgnore = IgnoreDirective{}
		}
	}

	if err := scanner.Err(); err != nil {
		return findings, ignoredCount, true, err
	}
	return findings, ignoredCount, true, nil
}

func (e *Engine) rulesForFile(relSlash string, ecoFilter map[model.Ecosystem]struct{}) []CompiledRule {
	lowerPath := strings.ToLower(relSlash)
	out := make([]CompiledRule, 0, len(e.rules))
	for _, cr := range e.rules {
		if len(ecoFilter) > 0 && cr.Rule.Ecosystem != model.EcoCommon {
			if _, ok := ecoFilter[cr.Rule.Ecosystem]; !ok {
				continue
			}
		}
		if len(cr.Extensions) > 0 {
			matched := false
			for _, ext := range cr.Extensions {
				if strings.HasSuffix(lowerPath, ext) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		out = append(out, cr)
	}
	return out
}

func shouldSkipFile(relSlash string, includeTests bool) bool {
	base := strings.ToLower(filepath.Base(relSlash))

	// Zero Secret Leak guard: never run regex scanning on local .env secret files.
	if base == ".env" || (strings.HasPrefix(base, ".env.") && !isExampleEnvFile(base)) {
		return true
	}
	if _, skip := skippedLockfiles[base]; skip {
		return true
	}
	if strings.HasSuffix(base, ".min.js") || strings.HasSuffix(base, ".min.css") {
		return true
	}
	if _, skip := skippedBinaryExts[strings.ToLower(filepath.Ext(base))]; skip {
		return true
	}
	if !includeTests && isTestFile(relSlash, base) {
		return true
	}
	return false
}

func isExampleEnvFile(lowerBase string) bool {
	return lowerBase == ".env.example" || lowerBase == ".env.sample" || lowerBase == ".env.template"
}

func isTestFile(relSlash, lowerBase string) bool {
	lowerRel := strings.ToLower(relSlash)
	switch {
	case strings.HasSuffix(lowerBase, "_test.go"),
		strings.HasSuffix(lowerBase, ".test.js"),
		strings.HasSuffix(lowerBase, ".spec.js"),
		strings.HasSuffix(lowerBase, ".test.jsx"),
		strings.HasSuffix(lowerBase, ".spec.jsx"),
		strings.HasSuffix(lowerBase, ".test.ts"),
		strings.HasSuffix(lowerBase, ".spec.ts"),
		strings.HasSuffix(lowerBase, ".test.tsx"),
		strings.HasSuffix(lowerBase, ".spec.tsx"),
		strings.HasPrefix(lowerBase, "test_") && strings.HasSuffix(lowerBase, ".py"),
		strings.HasSuffix(lowerBase, "_test.py"):
		return true
	case strings.Contains(lowerRel, "/__tests__/"),
		strings.HasPrefix(lowerRel, "__tests__/"):
		return true
	default:
		return false
	}
}

func isBinaryFile(f *os.File) (bool, error) {
	buf := make([]byte, binaryProbeBytes)
	n, err := f.Read(buf)
	if err != nil && err != io.EOF {
		return false, err
	}
	if _, seekErr := f.Seek(0, io.SeekStart); seekErr != nil {
		return false, seekErr
	}
	return bytes.IndexByte(buf[:n], 0) >= 0, nil
}

func buildIgnoreSet(ignorePaths []string) map[string]struct{} {
	list := ignorePaths
	if len(list) == 0 {
		list = defaultSkipDirs
	}
	set := make(map[string]struct{}, len(list))
	for _, p := range list {
		cleaned := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(p)), "./")
		if cleaned != "" && cleaned != "." {
			set[cleaned] = struct{}{}
		}
	}
	return set
}

func buildEcosystemFilter(ecos []model.Ecosystem) map[model.Ecosystem]struct{} {
	if len(ecos) == 0 {
		return nil
	}
	set := make(map[model.Ecosystem]struct{}, len(ecos))
	for _, eco := range ecos {
		if eco != "" {
			set[eco] = struct{}{}
		}
	}
	return set
}

func resolveMaxBytes(maxKB int) int64 {
	if maxKB <= 0 {
		return int64(defaultMaxFileSizeKB) * 1024
	}
	return int64(maxKB) * 1024
}

func severityToStatus(sev model.Severity) model.CheckStatus {
	switch sev {
	case model.SevCritical, model.SevHigh:
		return model.StatusFail
	default:
		return model.StatusWarn
	}
}

func sortScanFindings(findings []model.Finding) {
	slices.SortStableFunc(findings, func(a, b model.Finding) int {
		if c := cmp.Compare(a.ID, b.ID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.File, b.File); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Line, b.Line); c != 0 {
			return c
		}
		return cmp.Compare(a.Title, b.Title)
	})
}
