package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "runcard",
	Short: "Universal developer environment & project readiness toolkit",
	Long:  "Inspect project requirements, local environments, compatibility diffs, and code security hygiene.",
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}