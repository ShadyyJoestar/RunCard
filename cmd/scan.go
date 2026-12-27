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

		format, err := validateFormat(flagFormat, "terminal", "json")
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
		includeTests := cfg.Scanner.IncludeTests || flagScanIncludeTests
		rulesPath := cfg.ResolveRulesPath(flagRules, disc.RootDir)

		scanRes, err := scanner.Run(ctx, disc.RootDir, cfg, scanner.Options{
			Ecosystems:   activeEcos,
			RulesPath:    rulesPath,
			IncludeTests: includeTests,
			Audit:        flagScanAudit,
		})
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		exitCode := cfg.ExitCode(scanRes.Findings, flagStrict)
		w, closeFn, err := outputWriter(cmd.OutOrStdout(), flagOut)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		var renderErr error
		if format == "json" {
			snap := snapshot.Build(snapshot.BuildInput{
				ToolVersion: Version,
				OS:          runtime.GOOS,
				Arch:        runtime.GOARCH,
				ProjectName: disc.ProjectName,
				Ecosystems:  activeEcos,
				Findings:    scanRes.Findings,
			})
			renderErr = report.RenderJSON(w, snap)
		} else {
			noColor := shouldDisableColor(w, flagOut)
			host := fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH)

			fileWord := "files"
			if scanRes.Stats.FilesScanned == 1 {
				fileWord = "file"
			}
			emptyMsg := fmt.Sprintf("No security or secret issues found across %d scanned %s.", scanRes.Stats.FilesScanned, fileWord)
			emptyStatus := model.StatusPass
			if scanRes.Stats.FilesScanned == 0 {
				emptyMsg = "No scannable source files found in this directory."
				emptyStatus = model.StatusSkipped
			}

			renderErr = report.RenderTerminalWithOptions(w, report.TerminalOptions{
				Title:         "Security Scan",
				ProjectName:   disc.ProjectName,
				Ecosystems:    activeEcos,
				EmptyEcoLabel: "none detected (all rules active)",
				EmptyMessage:  emptyMsg,
				EmptyStatus:   emptyStatus,
				Host:          host,
				ToolVersion:   "v" + Version,
				Findings:      scanRes.Findings,
				NoColor:       noColor,
				ExitCode:      exitCode,
			})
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