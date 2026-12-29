package scanner

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/model"
	"github.com/ShadyyJoestar/RunCard/internal/rules"
)

type Options struct {
	Ecosystems   []model.Ecosystem
	RulesPath    string
	IncludeTests bool
	Audit        bool
}

type Stats struct {
	RulesLoaded    int
	FilesScanned   int
	FilesSkipped   int
	IgnoredMatches int
}

type Result struct {
	Findings []model.Finding
	Stats    Stats
}

func Run(ctx context.Context, rootDir string, cfg config.Config, opts Options) (Result, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return Result{}, fmt.Errorf("resolve scan directory: %w", err)
	}

	compiled, err := rules.LoadEffective(cfg, opts.RulesPath)
	if err != nil {
		return Result{}, err
	}

	engine := rules.NewEngine(compiled)
	yamlRes, err := engine.ScanDir(absRoot, rules.ScanOptions{
		IgnorePaths:   cfg.IgnorePaths,
		Ecosystems:    opts.Ecosystems,
		IncludeTests:  opts.IncludeTests,
		MaxFileSizeKB: cfg.Scanner.MaxFileSizeKB,
	})
	if err != nil {
		return Result{}, err
	}

	secretLines := make(map[string]struct{})
	for _, f := range yamlRes.Findings {
		if f.Category == model.CatSecret && f.File != "" && f.Line > 0 {
			secretLines[lineLocationKey(f.File, f.Line)] = struct{}{}
		}
	}

	disabled := buildDisabledRuleSet(cfg.Scanner.DisableRules)
	entRes := scanEntropyDir(absRoot, cfg, opts.IncludeTests, secretLines, disabled)
	astRes := scanGoASTDir(absRoot, cfg, opts.Ecosystems, opts.IncludeTests, disabled)
	astRes.findings = refineWeakCryptoImportFindings(absRoot, astRes.findings)

	combined := make([]model.Finding, 0, len(yamlRes.Findings)+len(entRes.findings)+len(astRes.findings))
	combined = append(combined, yamlRes.Findings...)
	combined = append(combined, entRes.findings...)
	combined = append(combined, astRes.findings...)

	if opts.Audit {
		combined = append(combined, runAudit(ctx, absRoot, cfg, opts.Ecosystems)...)
	}

	redacted := RedactFindings(combined)
	sortFindings(redacted)

	filesScanned, filesSkipped := mergeFileStats(yamlRes.Stats, astRes)

	return Result{
		Findings: redacted,
		Stats: Stats{
			RulesLoaded:    engine.RuleCount(),
			FilesScanned:   filesScanned,
			FilesSkipped:   filesSkipped,
			IgnoredMatches: yamlRes.Stats.IgnoredMatches + entRes.ignoredMatches + astRes.ignoredMatches,
		},
	}, nil
}

func buildDisabledRuleSet(ids []string) map[string]struct{} {
	if len(ids) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		norm := strings.ToUpper(strings.TrimSpace(id))
		if norm != "" {
			set[norm] = struct{}{}
		}
	}
	return set
}

func mergeFileStats(yamlStats rules.ScanStats, astRes astResult) (scanned, skipped int) {
	scannedSet := make(map[string]struct{}, len(yamlStats.ScannedPaths)+len(astRes.scannedPaths))
	for _, p := range yamlStats.ScannedPaths {
		scannedSet[p] = struct{}{}
	}
	for _, p := range astRes.scannedPaths {
		scannedSet[p] = struct{}{}
	}

	skippedSet := make(map[string]struct{}, len(yamlStats.SkippedPaths)+len(astRes.skippedPaths))
	for _, p := range yamlStats.SkippedPaths {
		if _, ok := scannedSet[p]; !ok {
			skippedSet[p] = struct{}{}
		}
	}
	for _, p := range astRes.skippedPaths {
		if _, ok := scannedSet[p]; !ok {
			skippedSet[p] = struct{}{}
		}
	}
	return len(scannedSet), len(skippedSet)
}

func sortFindings(findings []model.Finding) {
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
		if c := cmp.Compare(a.Title, b.Title); c != 0 {
			return c
		}
		return cmp.Compare(a.Status, b.Status)
	})
}
