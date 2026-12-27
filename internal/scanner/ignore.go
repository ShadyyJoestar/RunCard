package scanner

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/model"
	"github.com/ShadyyJoestar/RunCard/internal/rules"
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

type ignoreDirective = rules.IgnoreDirective

func parseIgnoreDirective(line string) ignoreDirective {
	return rules.ParseIgnoreDirective(line)
}

func isPureCommentLine(trimmed string) bool {
	return rules.IsPureCommentLine(trimmed)
}

func shouldSkipFile(relSlash string, includeTests bool) bool {
	base := strings.ToLower(filepath.Base(relSlash))

	// Zero Secret Leak guard: never scan real local .env files.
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

func lineLocationKey(relSlash string, line int) string {
	return relSlash + ":" + itoa(line)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}