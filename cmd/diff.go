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
		format, err := validateFormat(flagFormat, "terminal", "json", "html")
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

		diffRes := snapshot.Compare(snapA, snapB)
		exitCode := 0
		if flagStrict && snapshot.HasDiff(diffRes) {
			exitCode = 1
		}

		w, closeFn, err := outputWriter(cmd.OutOrStdout(), flagOut)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		var renderErr error
		switch format {
		case "json":
			out := diffRes
			if flagDiffOnlyChanges {
				out = snapshot.FilterChangesOnly(diffRes)
			}
			renderErr = report.RenderJSON(w, out)
		case "html":
			renderErr = report.RenderDiffHTML(w, diffRes, "v"+Version, flagDiffOnlyChanges, exitCode)
		default:
			noColor := shouldDisableColor(w, flagOut)
			renderErr = report.RenderDiffTerminal(w, diffRes, "v"+Version, flagDiffOnlyChanges, noColor, exitCode)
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
	diffCmd.Flags().BoolVar(&flagDiffOnlyChanges, "only-changes", false, "Show only differences and hide unchanged items")
	rootCmd.AddCommand(diffCmd)
}