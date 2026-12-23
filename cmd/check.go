package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

var checkCmd = &cobra.Command{
	Use:   "check",
	Short: "Inspect local environment against current project requirements",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("RunCard check ready.")
	},
}

func init() {
	rootCmd.AddCommand(checkCmd)
}