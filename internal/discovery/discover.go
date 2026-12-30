package discovery

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/model"
)

const maxDepth = 2

type Result struct {
	RootDir     string
	ProjectName string
	Ecosystems  []model.Ecosystem
	Manifests   map[model.Ecosystem][]string
}

func Discover(rootDir string, cfg config.Config) (Result, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return Result{}, fmt.Errorf("resolve directory: %w", err)
	}
	info, err := os.Stat(absRoot)
	if err != nil {
		return Result{}, fmt.Errorf("inspect directory: %w", err)
	}
	if !info.IsDir() {
		return Result{}, fmt.Errorf("target path is not a directory: %s", absRoot)
	}

	ignoreSet := make(map[string]struct{}, len(cfg.IgnorePaths))
	for _, p := range cfg.IgnorePaths {
		cleaned := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(p)), "./")
		if cleaned != "" && cleaned != "." {
			ignoreSet[cleaned] = struct{}{}
		}
	}

	ecoSet := make(map[model.Ecosystem]struct{})
	manifests := make(map[model.Ecosystem][]string)

	err = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d == nil || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		rel, relErr := filepath.Rel(absRoot, path)
		if relErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)

		if d.IsDir() {
			if relSlash != "." {
				if isIgnored(d.Name(), relSlash, ignoreSet) {
					return filepath.SkipDir
				}
				if strings.Count(relSlash, "/") >= maxDepth {
					return filepath.SkipDir
				}
			}
			return nil
		}

		if eco, ok := manifestEcosystem(d.Name()); ok {
			ecoSet[eco] = struct{}{}
			manifests[eco] = append(manifests[eco], relSlash)
		}
		return nil
	})
	if err != nil {
		return Result{}, fmt.Errorf("walk project directory: %w", err)
	}

	ecosystems := make([]model.Ecosystem, 0, len(ecoSet))
	for eco := range ecoSet {
		ecosystems = append(ecosystems, eco)
		slices.Sort(manifests[eco])
	}
	slices.Sort(ecosystems)

	return Result{
		RootDir:     absRoot,
		ProjectName: resolveProjectName(absRoot, cfg),
		Ecosystems:  ecosystems,
		Manifests:   manifests,
	}, nil
}

func ValidateOnlyFilter(onlyCSV string) error {
	if strings.TrimSpace(onlyCSV) == "" {
		return nil
	}

	found := false
	for _, token := range strings.Split(onlyCSV, ",") {
		raw := strings.ToLower(strings.TrimSpace(token))
		if raw == "" {
			continue
		}
		switch model.Ecosystem(raw) {
		case model.EcoCommon, model.EcoNode, model.EcoPython, model.EcoPHP, model.EcoGo:
			found = true
		default:
			return fmt.Errorf("unknown ecosystem %q in --only (valid: common, node, python, php, go)", raw)
		}
	}
	if !found {
		return fmt.Errorf("--only requires at least one ecosystem (valid: common, node, python, php, go)")
	}
	return nil
}

func FilterEcosystems(detected []model.Ecosystem, onlyCSV string) []model.Ecosystem {
	if strings.TrimSpace(onlyCSV) == "" {
		out := make([]model.Ecosystem, len(detected))
		copy(out, detected)
		return out
	}

	wanted := make(map[model.Ecosystem]struct{})
	for _, token := range strings.Split(onlyCSV, ",") {
		eco := model.Ecosystem(strings.ToLower(strings.TrimSpace(token)))
		if eco != "" {
			wanted[eco] = struct{}{}
		}
	}

	filtered := make([]model.Ecosystem, 0, len(detected))
	for _, eco := range detected {
		if _, ok := wanted[eco]; ok {
			filtered = append(filtered, eco)
		}
	}
	slices.Sort(filtered)
	return filtered
}

func isIgnored(name, relSlash string, ignoreSet map[string]struct{}) bool {
	if _, ok := ignoreSet[name]; ok {
		return true
	}
	_, ok := ignoreSet[relSlash]
	return ok
}

func manifestEcosystem(fileName string) (model.Ecosystem, bool) {
	switch fileName {
	case "package.json":
		return model.EcoNode, true
	case "pyproject.toml", "requirements.txt", "Pipfile":
		return model.EcoPython, true
	case "composer.json", "artisan":
		return model.EcoPHP, true
	case "go.mod":
		return model.EcoGo, true
	default:
		return "", false
	}
}

func resolveProjectName(absRoot string, cfg config.Config) string {
	if name := strings.TrimSpace(cfg.Project.Name); name != "" {
		return name
	}
	if name := readJSONName(filepath.Join(absRoot, "package.json")); name != "" {
		return name
	}
	if name := readJSONName(filepath.Join(absRoot, "composer.json")); name != "" {
		return name
	}
	if name := readGoModName(filepath.Join(absRoot, "go.mod")); name != "" {
		return name
	}
	return filepath.Base(absRoot)
}

func readJSONName(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var payload struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return ""
	}
	return strings.TrimSpace(payload.Name)
}

func readGoModName(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "module ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				mod := strings.Trim(fields[1], `"`)
				if idx := strings.LastIndex(mod, "/"); idx >= 0 && idx+1 < len(mod) {
					return mod[idx+1:]
				}
				return mod
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return ""
	}
	return ""
}
