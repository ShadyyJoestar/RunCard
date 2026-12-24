package config

import "github.com/ShadyyJoestar/RunCard/internal/model"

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
		IgnorePaths: []string{
			"node_modules",
			"vendor",
			".git",
			".venv",
			"venv",
			"__pycache__",
			"dist",
			"build",
			"testdata/fixtures",
		},
		Scanner: ScannerConfig{
			IncludeTests:     false,
			MaxFileSizeKB:    1024,
			EntropyThreshold: 4.2,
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