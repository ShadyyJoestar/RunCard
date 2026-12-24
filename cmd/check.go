package cmd

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"slices"

	"github.com/ShadyyJoestar/RunCard/internal/adapters"
	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/discovery"
	"github.com/ShadyyJoestar/RunCard/internal/model"
	"github.com/ShadyyJoestar/RunCard/internal/report"
	"github.com/spf13/cobra"
)

var checkCmd = &cobra.Command{
	Use:   "check",
	Short: "Inspect project manifests, environment readiness, and baseline hygiene",
	Run: func(cmd *cobra.Command, args []string) {
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}

		if err := discovery.ValidateOnlyFilter(flagOnly); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		cfg := config.Default()
		disc, err := discovery.Discover(flagDir, cfg)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		activeEcos := discovery.FilterEcosystems(disc.Ecosystems, flagOnly)
		allFindings := make([]model.Finding, 0)

		for _, adapter := range adapters.Registry() {
			if adapter.ID() != model.EcoCommon && !slices.Contains(activeEcos, adapter.ID()) {
				continue
			}
			detected, detErr := adapter.Detect(disc.RootDir)
			if detErr != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "Error: detect %s: %v\n", adapter.ID(), detErr)
				os.Exit(2)
			}
			if !detected {
				continue
			}
			res, inspErr := adapter.Inspect(ctx, disc.RootDir, cfg)
			if inspErr != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "Error: inspect %s: %v\n", adapter.ID(), inspErr)
				os.Exit(2)
			}
			allFindings = append(allFindings, res.Findings...)
		}

		noColor := shouldDisableColor(cmd.OutOrStdout())
		host := fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH)
		if err := report.RenderTerminal(
			cmd.OutOrStdout(),
			disc.ProjectName,
			activeEcos,
			host,
			"v"+Version,
			allFindings,
			noColor,
		); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: render report: %v\n", err)
			os.Exit(2)
		}

		if report.Summarize(allFindings).Fail > 0 {
			os.Exit(1)
		}
	},
}

func init() {
	rootCmd.AddCommand(checkCmd)
}