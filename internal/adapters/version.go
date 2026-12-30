package adapters

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const adapterMaxDepth = 2

var (
	defaultIgnoreDirs = []string{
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
	reRuntimeVersion    = regexp.MustCompile(`(\d+)\.(\d+)(?:\.(\d+))?`)
	reConstraintVersion = regexp.MustCompile(`^[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?$`)
	reOpSpace           = regexp.MustCompile(`([<>!=^~]+)\s+`)
)

type semver struct {
	major int
	minor int
	patch int
}

func findManifestDirs(rootDir string, ignorePaths []string, fileNames ...string) []string {
	ignoreList := ignorePaths
	if len(ignoreList) == 0 {
		ignoreList = defaultIgnoreDirs
	}
	ignoreSet := make(map[string]struct{}, len(ignoreList))
	for _, p := range ignoreList {
		cleaned := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(p)), "./")
		if cleaned != "" && cleaned != "." {
			ignoreSet[cleaned] = struct{}{}
		}
	}

	targetFiles := make(map[string]struct{}, len(fileNames))
	for _, name := range fileNames {
		targetFiles[name] = struct{}{}
	}

	dirSet := make(map[string]struct{})
	_ = filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d == nil || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		rel, relErr := filepath.Rel(rootDir, path)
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
				if strings.Count(relSlash, "/") >= adapterMaxDepth {
					return filepath.SkipDir
				}
			}
			return nil
		}

		if _, match := targetFiles[d.Name()]; match {
			dir := filepath.ToSlash(filepath.Dir(relSlash))
			dirSet[dir] = struct{}{}
		}
		return nil
	})

	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	slices.Sort(dirs)
	return dirs
}

func relFile(relDir, name string) string {
	if relDir == "." || relDir == "" {
		return filepath.ToSlash(name)
	}
	return filepath.ToSlash(relDir + "/" + name)
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func cdPrefix(relDir, cmd string) string {
	if relDir == "." || relDir == "" {
		return cmd
	}
	return "cd " + relDir + " && " + cmd
}

// parseVersionParts extracts a runtime version (requires at least major.minor)
// so stray single integers in warning banners are not mistaken for versions.
func parseVersionParts(raw string) (semver, int, string, bool) {
	m := reRuntimeVersion.FindStringSubmatch(raw)
	if len(m) == 0 {
		return semver{}, 0, "", false
	}
	major, err := strconv.Atoi(m[1])
	if err != nil {
		return semver{}, 0, "", false
	}
	minor, err := strconv.Atoi(m[2])
	if err != nil {
		return semver{}, 0, "", false
	}
	parts := 2
	patch := 0
	if m[3] != "" {
		if v, convErr := strconv.Atoi(m[3]); convErr == nil {
			patch = v
			parts = 3
		}
	}
	return semver{major: major, minor: minor, patch: patch}, parts, m[0], true
}

// parseConstraintVersionParts strictly parses a version token inside a range
// expression (supports 1, 2, or 3 numeric segments with optional leading v/V).
func parseConstraintVersionParts(raw string) (semver, int, string, bool) {
	m := reConstraintVersion.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) == 0 {
		return semver{}, 0, "", false
	}
	major, err := strconv.Atoi(m[1])
	if err != nil {
		return semver{}, 0, "", false
	}
	parts := 1
	minor, patch := 0, 0
	if m[2] != "" {
		v, convErr := strconv.Atoi(m[2])
		if convErr != nil {
			return semver{}, 0, "", false
		}
		minor = v
		parts = 2
	}
	if m[3] != "" {
		v, convErr := strconv.Atoi(m[3])
		if convErr != nil {
			return semver{}, 0, "", false
		}
		patch = v
		parts = 3
	}
	return semver{major: major, minor: minor, patch: patch}, parts, m[0], true
}

func compareSemver(a, b semver) int {
	switch {
	case a.major != b.major:
		if a.major < b.major {
			return -1
		}
		return 1
	case a.minor != b.minor:
		if a.minor < b.minor {
			return -1
		}
		return 1
	case a.patch != b.patch:
		if a.patch < b.patch {
			return -1
		}
		return 1
	default:
		return 0
	}
}

// checkVersionConstraint evaluates npm/composer/PEP-style version ranges
// (supports |, ||, spaces/commas, >=, <=, >, <, =, ==, !=, ^, ~, ~=, and x/* wildcards).
// Returns (satisfied, supported).
func checkVersionConstraint(actual semver, constraint string) (bool, bool) {
	cleaned := strings.TrimSpace(constraint)
	if cleaned == "" {
		return true, true
	}
	cleaned = strings.ReplaceAll(cleaned, "||", "|")
	groups := strings.Split(cleaned, "|")

	anySupported := false
	hasUnsupported := false
	for _, g := range groups {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		ok, supported := evalConstraintGroup(actual, g)
		if !supported {
			hasUnsupported = true
			continue
		}
		anySupported = true
		if ok {
			return true, true
		}
	}
	if hasUnsupported || !anySupported {
		return false, false
	}
	return false, true
}

func evalConstraintGroup(actual semver, group string) (bool, bool) {
	normalized := reOpSpace.ReplaceAllString(strings.ReplaceAll(group, ",", " "), "$1")
	tokens := strings.Fields(normalized)
	if len(tokens) == 0 {
		return false, false
	}

	allMatched := true
	for _, tok := range tokens {
		ok, supported := evalSingleTerm(actual, tok)
		if !supported {
			return false, false
		}
		if !ok {
			allMatched = false
		}
	}
	return allMatched, true
}

func evalSingleTerm(actual semver, term string) (bool, bool) {
	t := strings.TrimSpace(term)
	if t == "" {
		return false, false
	}

	op := ""
	rest := t
	for _, candidate := range []string{">=", "<=", "!=", "==", "~=", ">", "<", "=", "^", "~"} {
		if strings.HasPrefix(t, candidate) {
			op = candidate
			rest = strings.TrimSpace(strings.TrimPrefix(t, candidate))
			break
		}
	}
	if rest == "" {
		return false, false
	}

	if ok, supported, handled := evalWildcardTerm(actual, op, rest); handled {
		return ok, supported
	}

	target, parts, _, ok := parseConstraintVersionParts(rest)
	if !ok {
		return false, false
	}

	switch op {
	case ">=":
		return compareSemver(actual, target) >= 0, true
	case "<=":
		return compareSemver(actual, target) <= 0, true
	case ">":
		return compareSemver(actual, target) > 0, true
	case "<":
		return compareSemver(actual, target) < 0, true
	case "!=":
		return compareSemver(actual, target) != 0, true
	case "=", "==":
		if parts == 1 {
			return actual.major == target.major, true
		}
		if parts == 2 {
			return actual.major == target.major && actual.minor == target.minor, true
		}
		return compareSemver(actual, target) == 0, true
	case "^":
		if compareSemver(actual, target) < 0 {
			return false, true
		}
		var upper semver
		switch {
		case target.major > 0:
			upper = semver{major: target.major + 1}
		case target.minor > 0:
			upper = semver{major: 0, minor: target.minor + 1}
		default:
			upper = semver{major: 0, minor: 0, patch: target.patch + 1}
		}
		return compareSemver(actual, upper) < 0, true
	case "~":
		if compareSemver(actual, target) < 0 {
			return false, true
		}
		var upper semver
		if parts == 1 {
			upper = semver{major: target.major + 1}
		} else {
			upper = semver{major: target.major, minor: target.minor + 1}
		}
		return compareSemver(actual, upper) < 0, true
	case "~=":
		if compareSemver(actual, target) < 0 {
			return false, true
		}
		var upper semver
		if parts >= 3 {
			upper = semver{major: target.major, minor: target.minor + 1}
		} else {
			upper = semver{major: target.major + 1}
		}
		return compareSemver(actual, upper) < 0, true
	default:
		if parts == 1 {
			return actual.major == target.major, true
		}
		if parts == 2 {
			return actual.major == target.major && actual.minor == target.minor, true
		}
		return compareSemver(actual, target) == 0, true
	}
}

func evalWildcardTerm(actual semver, op, rest string) (ok bool, supported bool, handled bool) {
	s := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(rest), "v"), "V")
	segs := strings.Split(s, ".")

	hasWildcard := false
	for _, seg := range segs {
		if isWildcardSeg(seg) {
			hasWildcard = true
			break
		}
	}
	if !hasWildcard {
		return false, false, false
	}
	if len(segs) > 3 {
		return false, false, true
	}

	if isWildcardSeg(segs[0]) {
		for _, seg := range segs[1:] {
			if !isWildcardSeg(seg) {
				return false, false, true
			}
		}
		switch op {
		case "", "=", "==", ">=", "<=", "^", "~", "~=":
			return true, true, true
		case "!=", ">", "<":
			return false, true, true
		default:
			return false, false, true
		}
	}

	maj, err := strconv.Atoi(segs[0])
	if err != nil || maj < 0 {
		return false, false, true
	}

	// Major wildcard: e.g. 20.x, 20.*, 20.x.x
	if (len(segs) == 2 && isWildcardSeg(segs[1])) ||
		(len(segs) == 3 && isWildcardSeg(segs[1]) && isWildcardSeg(segs[2])) {
		switch op {
		case "", "=", "==", "^", "~", "~=":
			return actual.major == maj, true, true
		case "!=":
			return actual.major != maj, true, true
		case ">=":
			return actual.major >= maj, true, true
		case ">":
			return actual.major > maj, true, true
		case "<=":
			return actual.major <= maj, true, true
		case "<":
			return actual.major < maj, true, true
		default:
			return false, false, true
		}
	}

	// Minor wildcard: e.g. 8.2.x, ==3.12.*, !=3.11.*
	if len(segs) == 3 && isWildcardSeg(segs[2]) {
		minVal, convErr := strconv.Atoi(segs[1])
		if convErr != nil || minVal < 0 {
			return false, false, true
		}
		switch op {
		case "", "=", "==", "~", "~=":
			return actual.major == maj && actual.minor == minVal, true, true
		case "^":
			if maj > 0 {
				return actual.major == maj && actual.minor >= minVal, true, true
			}
			return actual.major == 0 && actual.minor == minVal, true, true
		case "!=":
			return !(actual.major == maj && actual.minor == minVal), true, true
		case ">=":
			return actual.major > maj || (actual.major == maj && actual.minor >= minVal), true, true
		case ">":
			return actual.major > maj || (actual.major == maj && actual.minor > minVal), true, true
		case "<=":
			return actual.major < maj || (actual.major == maj && actual.minor <= minVal), true, true
		case "<":
			return actual.major < maj || (actual.major == maj && actual.minor < minVal), true, true
		default:
			return false, false, true
		}
	}

	return false, false, true
}

func isWildcardSeg(seg string) bool {
	s := strings.ToLower(strings.TrimSpace(seg))
	return s == "*" || s == "x"
}
