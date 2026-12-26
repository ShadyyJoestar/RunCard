package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/model"
	rulesfs "github.com/ShadyyJoestar/RunCard/rules"
	"go.yaml.in/yaml/v3"
)

func LoadBuiltins() ([]CompiledRule, error) {
	entries, err := fs.ReadDir(rulesfs.BuiltinFS, ".")
	if err != nil {
		return nil, fmt.Errorf("read embedded rules directory: %w", err)
	}

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext == ".yaml" || ext == ".yml" {
			names = append(names, entry.Name())
		}
	}
	slices.Sort(names)

	compiled := make([]CompiledRule, 0, 32)
	seen := make(map[string]struct{})
	for _, name := range names {
		raw, readErr := fs.ReadFile(rulesfs.BuiltinFS, name)
		if readErr != nil {
			return nil, fmt.Errorf("read embedded rule file %s: %w", name, readErr)
		}
		fileRules, parseErr := parseAndCompileRuleFile(raw, "embedded:"+name)
		if parseErr != nil {
			return nil, parseErr
		}
		for _, cr := range fileRules {
			if _, dup := seen[cr.Rule.ID]; dup {
				return nil, fmt.Errorf("duplicate built-in rule ID %q in %s", cr.Rule.ID, name)
			}
			seen[cr.Rule.ID] = struct{}{}
			if !cr.Enabled {
				continue
			}
			compiled = append(compiled, cr)
		}
	}
	return compiled, nil
}

func LoadFromPath(path string) ([]CompiledRule, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect custom rules path %s: %w", path, err)
	}

	var files []string
	if !info.IsDir() {
		files = append(files, path)
	} else {
		walkErr := filepath.WalkDir(path, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.IsDir() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if ext == ".yaml" || ext == ".yml" {
				files = append(files, p)
			}
			return nil
		})
		if walkErr != nil {
			return nil, fmt.Errorf("walk custom rules directory %s: %w", path, walkErr)
		}
		slices.Sort(files)
	}

	compiled := make([]CompiledRule, 0)
	for _, filePath := range files {
		raw, readErr := os.ReadFile(filePath)
		if readErr != nil {
			return nil, fmt.Errorf("read custom rule file %s: %w", filePath, readErr)
		}
		fileRules, parseErr := parseAndCompileRuleFile(raw, filePath)
		if parseErr != nil {
			return nil, parseErr
		}
		compiled = append(compiled, fileRules...)
	}
	return compiled, nil
}

// LoadEffective loads built-in rules, overlays custom rules from customPath (if provided),
// overrides matching IDs, removes rules marked enabled: false, and drops IDs listed in
// cfg.Scanner.DisableRules.
func LoadEffective(cfg config.Config, customPath string) ([]CompiledRule, error) {
	builtins, err := LoadBuiltins()
	if err != nil {
		return nil, err
	}

	merged := make(map[string]CompiledRule, len(builtins))
	for _, cr := range builtins {
		merged[cr.Rule.ID] = cr
	}

	if strings.TrimSpace(customPath) != "" {
		customs, loadErr := LoadFromPath(customPath)
		if loadErr != nil {
			return nil, loadErr
		}
		for _, cr := range customs {
			if !cr.Enabled {
				delete(merged, cr.Rule.ID)
				continue
			}
			merged[cr.Rule.ID] = cr
		}
	}

	disabled := make(map[string]struct{}, len(cfg.Scanner.DisableRules))
	for _, id := range cfg.Scanner.DisableRules {
		norm := strings.ToUpper(strings.TrimSpace(id))
		if norm != "" {
			disabled[norm] = struct{}{}
		}
	}

	ids := make([]string, 0, len(merged))
	for id := range merged {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	out := make([]CompiledRule, 0, len(ids))
	for _, id := range ids {
		if _, skip := disabled[id]; skip {
			continue
		}
		cr := merged[id]
		if !cr.Enabled {
			continue
		}
		out = append(out, cr)
	}
	return out, nil
}

func parseAndCompileRuleFile(raw []byte, sourceName string) ([]CompiledRule, error) {
	cleaned := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})

	var rf RuleFile
	dec := yaml.NewDecoder(bytes.NewReader(cleaned))
	dec.KnownFields(true)
	if err := dec.Decode(&rf); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse YAML rules in %s: %w", sourceName, err)
	}

	compiled := make([]CompiledRule, 0, len(rf.Rules))
	for idx, r := range rf.Rules {
		cr, err := compileRule(r)
		if err != nil {
			return nil, fmt.Errorf("invalid rule #%d (%q) in %s: %w", idx+1, r.ID, sourceName, err)
		}
		compiled = append(compiled, cr)
	}
	return compiled, nil
}

func compileRule(r Rule) (CompiledRule, error) {
	r.ID = strings.ToUpper(strings.TrimSpace(r.ID))
	if r.ID == "" {
		return CompiledRule{}, errors.New("id is required")
	}

	if r.Enabled != nil && !*r.Enabled {
		if strings.TrimSpace(r.Pattern) != "" {
			if _, err := regexp.Compile(r.Pattern); err != nil {
				return CompiledRule{}, fmt.Errorf("invalid RE2 pattern %q: %w", r.Pattern, err)
			}
		}
		if strings.TrimSpace(r.ExcludePattern) != "" {
			if _, err := regexp.Compile(r.ExcludePattern); err != nil {
				return CompiledRule{}, fmt.Errorf("invalid RE2 exclude_pattern %q: %w", r.ExcludePattern, err)
			}
		}
		return CompiledRule{
			Rule:    r,
			Enabled: false,
		}, nil
	}

	r.Category = model.FindingCategory(strings.ToLower(strings.TrimSpace(string(r.Category))))
	switch r.Category {
	case model.CatEnvironment, model.CatDependency, model.CatConfig, model.CatSecurity, model.CatSecret:
	default:
		return CompiledRule{}, fmt.Errorf("invalid category %q", r.Category)
	}

	r.Ecosystem = model.Ecosystem(strings.ToLower(strings.TrimSpace(string(r.Ecosystem))))
	switch r.Ecosystem {
	case model.EcoCommon, model.EcoNode, model.EcoPython, model.EcoPHP, model.EcoGo:
	default:
		return CompiledRule{}, fmt.Errorf("invalid ecosystem %q", r.Ecosystem)
	}

	r.Severity = model.Severity(strings.ToLower(strings.TrimSpace(string(r.Severity))))
	switch r.Severity {
	case model.SevInfo, model.SevWarn, model.SevHigh, model.SevCritical:
	default:
		return CompiledRule{}, fmt.Errorf("invalid severity %q", r.Severity)
	}

	if strings.TrimSpace(r.Pattern) == "" {
		return CompiledRule{}, errors.New("pattern is required")
	}
	patternRe, err := regexp.Compile(r.Pattern)
	if err != nil {
		return CompiledRule{}, fmt.Errorf("invalid RE2 pattern %q: %w", r.Pattern, err)
	}

	var excludeRe *regexp.Regexp
	if strings.TrimSpace(r.ExcludePattern) != "" {
		excludeRe, err = regexp.Compile(r.ExcludePattern)
		if err != nil {
			return CompiledRule{}, fmt.Errorf("invalid RE2 exclude_pattern %q: %w", r.ExcludePattern, err)
		}
	}

	r.Message = strings.TrimSpace(r.Message)
	if r.Message == "" {
		return CompiledRule{}, errors.New("message is required")
	}
	r.Fix = strings.TrimSpace(r.Fix)
	if r.Fix == "" {
		return CompiledRule{}, errors.New("fix is required")
	}
	r.Title = strings.TrimSpace(r.Title)
	if r.Title == "" {
		r.Title = r.Message
	}

	exts := make([]string, 0, len(r.Extensions))
	for _, e := range r.Extensions {
		norm := strings.ToLower(strings.TrimSpace(e))
		if norm == "" {
			continue
		}
		if !strings.HasPrefix(norm, ".") {
			norm = "." + norm
		}
		exts = append(exts, norm)
	}
	slices.Sort(exts)
	r.Extensions = exts

	mask := r.Mask || r.Category == model.CatSecret
	r.Mask = mask

	return CompiledRule{
		Rule:       r,
		PatternRe:  patternRe,
		ExcludeRe:  excludeRe,
		Extensions: exts,
		Mask:       mask,
		Enabled:    true,
	}, nil
}