package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/model"
	"go.yaml.in/yaml/v3"
)

const DefaultFileName = ".runcard.yml"

type Config struct {
	Version     string        `yaml:"version"`
	Project     ProjectConfig `yaml:"project"`
	IgnorePaths []string      `yaml:"ignore_paths"`
	Scanner     ScannerConfig `yaml:"scanner"`
	Env         EnvConfig     `yaml:"env"`
	Policy      PolicyConfig  `yaml:"policy"`
}

type ProjectConfig struct {
	Name       string            `yaml:"name"`
	Ecosystems []model.Ecosystem `yaml:"ecosystems"`
}

type ScannerConfig struct {
	IncludeTests     bool     `yaml:"include_tests"`
	MaxFileSizeKB    int      `yaml:"max_file_size_kb"`
	EntropyThreshold float64  `yaml:"entropy_threshold"`
	CustomRulesDir   string   `yaml:"custom_rules_dir"`
	DisableRules     []string `yaml:"disable_rules"`
}

type EnvConfig struct {
	ExampleFile      string `yaml:"example_file"`
	TargetFile       string `yaml:"target_file"`
	RequireGitignore bool   `yaml:"require_gitignore"`
}

type PolicyConfig struct {
	Strict         bool           `yaml:"strict"`
	FailOnSeverity model.Severity `yaml:"fail_on_severity"`
}

func Default() Config {
	return Config{
		Version: "1.0",
		Project: ProjectConfig{
			Ecosystems: []model.Ecosystem{},
		},
		IgnorePaths: []string{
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
		},
		Scanner: ScannerConfig{
			IncludeTests:     false,
			MaxFileSizeKB:    1024,
			EntropyThreshold: 4.2,
			DisableRules:     []string{},
		},
		Env: EnvConfig{
			ExampleFile:      ".env.example",
			TargetFile:       ".env",
			RequireGitignore: true,
		},
		Policy: PolicyConfig{
			Strict:         false,
			FailOnSeverity: model.SevHigh,
		},
	}
}

// Load reads .runcard.yml (or .runcard.yaml) from rootDir and merges it on top of Default().
// Returns (config, loadedPath, found, err). If no config file exists, found is false and err is nil.
func Load(rootDir string) (Config, string, bool, error) {
	cfg := Default()
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return cfg, "", false, fmt.Errorf("resolve config directory: %w", err)
	}

	var configPath string
	for _, name := range []string{DefaultFileName, ".runcard.yaml"} {
		candidate := filepath.Join(absRoot, name)
		info, statErr := os.Stat(candidate)
		if statErr == nil && !info.IsDir() {
			configPath = candidate
			break
		}
	}
	if configPath == "" {
		return cfg, "", false, nil
	}

	raw, err := os.ReadFile(configPath)
	if err != nil {
		return cfg, configPath, true, fmt.Errorf("read %s: %w", configPath, err)
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})

	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return cfg, configPath, true, fmt.Errorf("parse %s: %w", configPath, err)
	}

	if err := cfg.Validate(); err != nil {
		return cfg, configPath, true, fmt.Errorf("invalid config %s: %w", configPath, err)
	}
	return cfg, configPath, true, nil
}

func (c *Config) Validate() error {
	if strings.TrimSpace(c.Version) == "" {
		c.Version = "1.0"
	}
	if strings.TrimSpace(c.Env.ExampleFile) == "" {
		c.Env.ExampleFile = ".env.example"
	}
	if strings.TrimSpace(c.Env.TargetFile) == "" {
		c.Env.TargetFile = ".env"
	}
	if c.Scanner.MaxFileSizeKB < 0 {
		return fmt.Errorf("scanner.max_file_size_kb must be >= 0")
	}
	if c.Scanner.MaxFileSizeKB == 0 {
		c.Scanner.MaxFileSizeKB = 1024
	}
	if c.Scanner.EntropyThreshold < 0 {
		return fmt.Errorf("scanner.entropy_threshold must be >= 0")
	}
	if c.Scanner.EntropyThreshold == 0 {
		c.Scanner.EntropyThreshold = 4.2
	}

	sev := model.Severity(strings.ToLower(strings.TrimSpace(string(c.Policy.FailOnSeverity))))
	if sev == "" {
		sev = model.SevHigh
	}
	switch sev {
	case model.SevInfo, model.SevWarn, model.SevHigh, model.SevCritical:
		c.Policy.FailOnSeverity = sev
	default:
		return fmt.Errorf("policy.fail_on_severity %q is invalid (valid: info, warn, high, critical)", sev)
	}

	if c.Project.Ecosystems == nil {
		c.Project.Ecosystems = []model.Ecosystem{}
	}
	if c.Scanner.DisableRules == nil {
		c.Scanner.DisableRules = []string{}
	}
	return nil
}

func (c Config) ShouldFail(findings []model.Finding, strictFlag bool) bool {
	threshold := severityRank(c.Policy.FailOnSeverity)
	if c.Policy.FailOnSeverity == "" {
		threshold = severityRank(model.SevHigh)
	}
	if strictFlag || c.Policy.Strict {
		warnRank := severityRank(model.SevWarn)
		if warnRank < threshold {
			threshold = warnRank
		}
	}

	for _, f := range findings {
		if f.Status != model.StatusFail && f.Status != model.StatusWarn {
			continue
		}
		sev := f.Severity
		if sev == "" {
			if f.Status == model.StatusFail {
				sev = model.SevHigh
			} else {
				sev = model.SevWarn
			}
		}
		if severityRank(sev) >= threshold {
			return true
		}
	}
	return false
}

func severityRank(sev model.Severity) int {
	switch model.Severity(strings.ToLower(strings.TrimSpace(string(sev)))) {
	case model.SevCritical:
		return 3
	case model.SevHigh:
		return 2
	case model.SevWarn:
		return 1
	case model.SevInfo:
		return 0
	default:
		return 0
	}
}

func (c Config) ExitCode(findings []model.Finding, strictFlag bool) int {
	if c.ShouldFail(findings, strictFlag) {
		return 1
	}
	return 0
}

func (c Config) ResolveRulesPath(flagRules, rootDir string) string {
	chosen := strings.TrimSpace(flagRules)
	if chosen == "" {
		chosen = strings.TrimSpace(c.Scanner.CustomRulesDir)
	}
	if chosen == "" {
		return ""
	}
	if filepath.IsAbs(chosen) {
		return chosen
	}
	return filepath.Join(rootDir, chosen)
}

func Save(path string, cfg Config, force bool) error {
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s already exists (use --force to overwrite)", path)
		}
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create directory %s: %w", dir, err)
		}
	}
	body, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	header := "# RunCard configuration (schema v1.0)\n# Docs: https://github.com/ShadyyJoestar/RunCard\n\n"
	if err := os.WriteFile(path, []byte(header+string(body)), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}