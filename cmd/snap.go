package cmd

import (
	"context"
	"fmt"
	"os"
	"runtime"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/discovery"
	"github.com/ShadyyJoestar/RunCard/internal/model"
	"github.com/ShadyyJoestar/RunCard/internal/report"
	"github.com/ShadyyJoestar/RunCard/internal/scanner"
	"github.com/ShadyyJoestar/RunCard/internal/snapshot"
	"github.com/spf13/cobra"
)

var (
	flagSnapLabel       string
	flagSnapIncludeScan bool
)

var snapCmd = &cobra.Command{
	Use:   "snap",
	Short: "Export a redacted JSON v1.0 environment snapshot",
	Run: func(cmd *cobra.Command, args []string) {
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}

		if f := cmd.Flags().Lookup("format"); f != nil && f.Changed {
			if _, err := validateFormat(flagFormat, "json"); err != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
				os.Exit(2)
			}
		}
		if err := discovery.ValidateOnlyFilter(flagOnly); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		cfg, _, _, err := config.Load(flagDir)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		disc, err := discovery.Discover(flagDir, cfg)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		activeEcos := discovery.FilterEcosystems(disc.Ecosystems, flagOnly)
		scanEcos := scannerEcosystems(disc.Ecosystems, flagOnly)
		insp, err := runInspection(ctx, disc, cfg, activeEcos)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		findings := make([]model.Finding, 0, len(insp.Findings))
		findings = append(findings, insp.Findings...)

		if flagSnapIncludeScan {
			rulesPath := cfg.ResolveRulesPath(flagRules, disc.RootDir)
			scanRes, scanErr := scanner.Run(ctx, disc.RootDir, cfg, scanner.Options{
				Ecosystems:   scanEcos,
				RulesPath:    rulesPath,
				IncludeTests: cfg.Scanner.IncludeTests,
				Audit:        false,
			})
			if scanErr != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", scanErr)
				os.Exit(2)
			}
			findings = append(findings, scanRes.Findings...)
		}

		snap := snapshot.Build(snapshot.BuildInput{
			ToolVersion:  Version,
			MachineLabel: flagSnapLabel,
			OS:           runtime.GOOS,
			Arch:         runtime.GOARCH,
			ProjectName:  disc.ProjectName,
			Ecosystems:   activeEcos,
			Runtimes:     insp.Runtimes,
			Extensions:   insp.Extensions,
			EnvKeys:      insp.EnvKeys,
			Findings:     findings,
		})

		w, closeFn, err := outputWriter(cmd.OutOrStdout(), flagOut)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		renderErr := report.RenderJSON(w, snap)
		closeErr := closeFn()
		if renderErr != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: write snapshot JSON: %v\n", renderErr)
			os.Exit(2)
		}
		if closeErr != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: close output: %v\n", closeErr)
			os.Exit(2)
		}

		if flagOut != "" {
			fmt.Fprintf(cmd.ErrOrStderr(), "Snapshot written to %s (label: %s)\n", flagOut, snap.Machine.Label)
		}
		if cfg.ExitCode(snap.Findings, flagStrict) != 0 {
			os.Exit(1)
		}
	},
}

func init() {
	snapCmd.Flags().StringVar(&flagSnapLabel, "label", "", "Machine label for the snapshot (defaults to a non-identifying OS/architecture label)")
	snapCmd.Flags().BoolVar(&flagSnapIncludeScan, "include-scan", true, "Include security scan findings in the snapshot")
	rootCmd.AddCommand(snapCmd)
}
