package cmd

import (
	"context"
	"fmt"
	"os"
	"runtime"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/discovery"
	"github.com/ShadyyJoestar/RunCard/internal/report"
	"github.com/ShadyyJoestar/RunCard/internal/scanner"
	"github.com/ShadyyJoestar/RunCard/internal/snapshot"
	"github.com/spf13/cobra"
)

var (
	flagScanAudit        bool
	flagScanIncludeTests bool
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Run security hygiene, secret detection, static YAML rules, Go AST, and optional audit",
	Run: func(cmd *cobra.Command, args []string) {
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}

		format, err := validateFormat(flagFormat, "terminal", "json", "html")
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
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
		includeTests := cfg.Scanner.IncludeTests || flagScanIncludeTests
		rulesPath := cfg.ResolveRulesPath(flagRules, disc.RootDir)

		scanRes, err := scanner.Run(ctx, disc.RootDir, cfg, scanner.Options{
			Ecosystems:   scanEcos,
			RulesPath:    rulesPath,
			IncludeTests: includeTests,
			Audit:        flagScanAudit,
		})
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		exitCode := cfg.ExitCode(scanRes.Findings, flagStrict)
		host := fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH)
		w, closeFn, err := outputWriter(cmd.OutOrStdout(), flagOut)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		var renderErr error
		switch format {
		case "json":
			snap := snapshot.Build(snapshot.BuildInput{
				ToolVersion: Version,
				OS:          runtime.GOOS,
				Arch:        runtime.GOARCH,
				ProjectName: disc.ProjectName,
				Ecosystems:  activeEcos,
				Findings:    scanRes.Findings,
			})
			renderErr = report.RenderJSON(w, snap)
		case "html":
			renderErr = report.RenderHTML(w, report.HTMLInput{
				Title:          "Security & Secrets Scan",
				ProjectName:    disc.ProjectName,
				Ecosystems:     activeEcos,
				Host:           host,
				ToolVersion:    "v" + Version,
				ExitCode:       exitCode,
				Findings:       scanRes.Findings,
				ShowScanStats:  true,
				FilesScanned:   scanRes.Stats.FilesScanned,
				FilesSkipped:   scanRes.Stats.FilesSkipped,
				IgnoredMatches: scanRes.Stats.IgnoredMatches,
			})
		default:
			noColor := shouldDisableColor(w, flagOut)
			renderErr = report.RenderTerminalWithTitle(
				w,
				"Security Scan",
				disc.ProjectName,
				activeEcos,
				host,
				"v"+Version,
				scanRes.Findings,
				noColor,
				exitCode,
			)
			if renderErr == nil {
				_, renderErr = fmt.Fprintf(
					w,
					"Scan stats: %d rules loaded · %d files scanned · %d skipped · %d ignored\n",
					scanRes.Stats.RulesLoaded,
					scanRes.Stats.FilesScanned,
					scanRes.Stats.FilesSkipped,
					scanRes.Stats.IgnoredMatches,
				)
			}
		}

		closeErr := closeFn()
		if renderErr != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: render report: %v\n", renderErr)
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
	scanCmd.Flags().BoolVar(&flagScanAudit, "audit", false, "Run optional dependency vulnerability audits (requires network & CLI tools)")
	scanCmd.Flags().BoolVar(&flagScanIncludeTests, "include-tests", false, "Include test files in security scanning")
	rootCmd.AddCommand(scanCmd)
}
