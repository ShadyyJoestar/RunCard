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
		"node_modules", "vendor", ".git", ".venv", "venv", "__pycache__", "dist", "build",
	}
	reSemver  = regexp.MustCompile(`(\d+)(?:\.(\d+))?(?:\.(\d+))?`)
	reOpSpace = regexp.MustCompile(`([<>!=^~]+)\s+`)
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
		if err != nil {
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

func parseVersionParts(raw string) (semver, int, string, bool) {
	m := reSemver.FindStringSubmatch(raw)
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
		if v, convErr := strconv.Atoi(m[2]); convErr == nil {
			minor = v
			parts = 2
		}
	}
	if m[3] != "" {
		if v, convErr := strconv.Atoi(m[3]); convErr == nil {
			patch = v
			parts = 3
		}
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
	for _, g := range groups {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		ok, supported := evalConstraintGroup(actual, g)
		if !supported {
			continue
		}
		anySupported = true
		if ok {
			return true, true
		}
	}
	if !anySupported {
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

	anySupported := false
	for _, tok := range tokens {
		ok, supported := evalSingleTerm(actual, tok)
		if !supported {
			continue
		}
		anySupported = true
		if !ok {
			return false, true
		}
	}
	if !anySupported {
		return false, false
	}
	return true, true
}

func evalSingleTerm(actual semver, term string) (bool, bool) {
	t := strings.TrimSpace(term)
	if t == "" || t == "*" || strings.EqualFold(t, "x") {
		return true, true
	}

	// Wildcard like 20.x, 20.*, 8.2.x
	if strings.Contains(t, "*") || strings.Contains(strings.ToLower(t), "x") {
		segs := strings.Split(strings.TrimPrefix(t, "v"), ".")
		if len(segs) >= 1 && !isWildcardSeg(segs[0]) {
			maj, err := strconv.Atoi(segs[0])
			if err != nil {
				return false, false
			}
			if actual.major != maj {
				return false, true
			}
			if len(segs) >= 2 && !isWildcardSeg(segs[1]) {
				minVal, err := strconv.Atoi(segs[1])
				if err != nil {
					return false, false
				}
				return actual.minor == minVal, true
			}
			return true, true
		}
		return true, true
	}

	op := ""
	rest := t
	for _, candidate := range []string{">=", "<=", "!=", "==", "~=", ">", "<", "=", "^", "~"} {
		if strings.HasPrefix(t, candidate) {
			op = candidate
			rest = strings.TrimPrefix(t, candidate)
			break
		}
	}

	target, parts, _, ok := parseVersionParts(rest)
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

func isWildcardSeg(seg string) bool {
	s := strings.ToLower(strings.TrimSpace(seg))
	return s == "*" || s == "x"
}