package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/model"
	"github.com/spf13/cobra"
)

var (
	Version = "0.1.0-dev"

	flagDir     string
	flagOnly    string
	flagFormat  string
	flagStrict  bool
	flagRules   string
	flagOut     string
	flagNoColor bool
)

var rootCmd = &cobra.Command{
	Use:           "runcard",
	Short:         "Flexible developer environment & project readiness toolkit",
	Long:          "Inspect project requirements, local environments, compatibility diffs, and code security hygiene.",
	Version:       Version,
	SilenceErrors: true,
	SilenceUsage:  true,
}

func Execute() {
	rootCmd.Version = Version
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(2)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVar(&flagDir, "dir", ".", "Target project directory")
	rootCmd.PersistentFlags().StringVar(&flagOnly, "only", "", "Comma-separated ecosystem filter (common,node,python,php,go)")
	rootCmd.PersistentFlags().StringVar(&flagFormat, "format", "terminal", "Output format (terminal, json, html)")
	rootCmd.PersistentFlags().BoolVar(&flagStrict, "strict", false, "Treat warnings as failing checks (exit code 1)")
	rootCmd.PersistentFlags().StringVar(&flagRules, "rules", "", "Path to custom YAML rules file or directory")
	rootCmd.PersistentFlags().StringVar(&flagOut, "out", "", "Write output to file instead of stdout")
	rootCmd.PersistentFlags().BoolVar(&flagNoColor, "no-color", false, "Disable ANSI terminal colors")
}

func validateFormat(raw string, allowed ...string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" {
		return allowed[0], nil
	}
	if slices.Contains(allowed, norm) {
		return norm, nil
	}
	return "", fmt.Errorf("unsupported --format %q for this command (supported: %s)", raw, strings.Join(allowed, ", "))
}

func shouldDisableColor(w io.Writer, outPath string) bool {
	if flagNoColor || strings.TrimSpace(outPath) != "" || os.Getenv("NO_COLOR") != "" {
		return true
	}
	if f, ok := w.(*os.File); ok {
		if info, err := f.Stat(); err == nil {
			return (info.Mode() & os.ModeCharDevice) == 0
		}
	}
	return false
}

func outputWriter(defaultOut io.Writer, outPath string) (io.Writer, func() error, error) {
	trimmed := strings.TrimSpace(outPath)
	if trimmed == "" {
		return defaultOut, func() error { return nil }, nil
	}
	dir := filepath.Dir(trimmed)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, nil, fmt.Errorf("create output directory %s: %w", dir, err)
		}
	}
	f, err := os.Create(trimmed)
	if err != nil {
		return nil, nil, fmt.Errorf("create output file %s: %w", trimmed, err)
	}
	return f, f.Close, nil
}

// scannerEcosystems preserves an explicit --only selection even when none of
// those ecosystems is detected in project manifests. An empty filter means
// "scan every ecosystem", so passing FilterEcosystems' empty result here would
// accidentally widen --only node into an unrestricted scan.
func scannerEcosystems(detected []model.Ecosystem, onlyCSV string) []model.Ecosystem {
	if strings.TrimSpace(onlyCSV) == "" {
		out := append([]model.Ecosystem(nil), detected...)
		slices.Sort(out)
		return out
	}

	seen := make(map[model.Ecosystem]struct{})
	out := make([]model.Ecosystem, 0)
	for _, token := range strings.Split(onlyCSV, ",") {
		eco := model.Ecosystem(strings.ToLower(strings.TrimSpace(token)))
		if eco == "" {
			continue
		}
		if _, exists := seen[eco]; exists {
			continue
		}
		seen[eco] = struct{}{}
		out = append(out, eco)
	}
	slices.Sort(out)
	return out
}
