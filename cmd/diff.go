package cmd

import (
	"fmt"
	"os"

	"github.com/ShadyyJoestar/RunCard/internal/report"
	"github.com/ShadyyJoestar/RunCard/internal/snapshot"
	"github.com/spf13/cobra"
)

var flagDiffOnlyChanges bool

var diffCmd = &cobra.Command{
	Use:   "diff <file-a.json> <file-b.json>",
	Short: "Compare two RunCard JSON v1.0 snapshots",
	Args:  cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		format, err := validateFormat(flagFormat, "terminal", "json")
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		snapA, err := snapshot.LoadSnapshot(args[0])
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}
		snapB, err := snapshot.LoadSnapshot(args[1])
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		rawDiff := snapshot.Compare(snapA, snapB)
		displayDiff := rawDiff
		if flagDiffOnlyChanges {
			displayDiff = snapshot.FilterChangesOnly(rawDiff)
		}

		exitCode := 0
		if flagStrict && snapshot.HasDiff(rawDiff) {
			exitCode = 1
		}

		w, closeFn, err := outputWriter(cmd.OutOrStdout(), flagOut)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		var renderErr error
		if format == "json" {
			renderErr = report.RenderJSON(w, displayDiff)
		} else {
			noColor := shouldDisableColor(w, flagOut)
			renderErr = report.RenderDiffTerminal(w, displayDiff, "v"+Version, flagDiffOnlyChanges, noColor, exitCode)
		}

		closeErr := closeFn()
		if renderErr != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: render diff: %v\n", renderErr)
			os.Exit(2)
		}
		if closeErr != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: close output: %v\n", closeErr)
			os.Exit(2)
		}
		if exitCode != 0 {
			os.Exit(exitCode)
		}
	},
}

func init() {
	diffCmd.Flags().BoolVar(&flagDiffOnlyChanges, "only-changes", false, "Hide unchanged runtimes, extensions, env keys, and findings")
	rootCmd.AddCommand(diffCmd)
}