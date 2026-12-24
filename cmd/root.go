package cmd

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
)

var (
	Version = "0.1.0-dev"

	flagDir     string
	flagOnly    string
	flagNoColor bool
)

var rootCmd = &cobra.Command{
	Use:     "runcard",
	Short:   "Universal developer environment & project readiness toolkit",
	Long:    "Inspect project requirements, local environments, compatibility diffs, and code security hygiene.",
	Version: Version,
}

func Execute() {
	rootCmd.Version = Version
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVar(&flagDir, "dir", ".", "Target project directory")
	rootCmd.PersistentFlags().StringVar(&flagOnly, "only", "", "Comma-separated ecosystem filter (node,python,php,go)")
	rootCmd.PersistentFlags().BoolVar(&flagNoColor, "no-color", false, "Disable ANSI terminal colors")
}

func shouldDisableColor(w io.Writer) bool {
	if flagNoColor || os.Getenv("NO_COLOR") != "" {
		return true
	}
	if f, ok := w.(*os.File); ok {
		if info, err := f.Stat(); err == nil {
			return (info.Mode() & os.ModeCharDevice) == 0
		}
	}
	return false
}