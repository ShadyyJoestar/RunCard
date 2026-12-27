package rules

import (
	"regexp"

	"github.com/ShadyyJoestar/RunCard/internal/model"
)

type RuleFile struct {
	Version string `yaml:"version"`
	Rules   []Rule `yaml:"rules"`
}

type Rule struct {
	ID             string                `yaml:"id"`
	Enabled        *bool                 `yaml:"enabled,omitempty"`
	Category       model.FindingCategory `yaml:"category"`
	Ecosystem      model.Ecosystem       `yaml:"ecosystem"`
	Severity       model.Severity        `yaml:"severity"`
	Title          string                `yaml:"title"`
	Extensions     []string              `yaml:"extensions"`
	Pattern        string                `yaml:"pattern"`
	ExcludePattern string                `yaml:"exclude_pattern"`
	Message        string                `yaml:"message"`
	Fix            string                `yaml:"fix"`
	Mask           bool                  `yaml:"mask"`
}

type CompiledRule struct {
	Rule       Rule
	PatternRe  *regexp.Regexp
	ExcludeRe  *regexp.Regexp
	Extensions []string
	Mask       bool
	Enabled    bool
}

type ScanOptions struct {
	IgnorePaths   []string
	Ecosystems    []model.Ecosystem
	IncludeTests  bool
	MaxFileSizeKB int
}

type ScanStats struct {
	FilesScanned   int
	FilesSkipped   int
	IgnoredMatches int
	ScannedPaths   []string
	SkippedPaths   []string
}

type ScanResult struct {
	Findings []model.Finding
	Stats    ScanStats
}