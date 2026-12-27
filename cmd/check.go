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
	"github.com/ShadyyJoestar/RunCard/internal/snapshot"
	"github.com/spf13/cobra"
)

type inspectionResult struct {
	Runtimes   map[string]model.RuntimeInfo
	Extensions map[string][]string
	EnvKeys    map[string]model.EnvKeyStatus
	Findings   []model.Finding
}

func runInspection(
	ctx context.Context,
	disc discovery.Result,
	cfg config.Config,
	activeEcos []model.Ecosystem,
) (inspectionResult, error) {
	merged := inspectionResult{
		Runtimes:   make(map[string]model.RuntimeInfo),
		Extensions: make(map[string][]string),
		EnvKeys:    make(map[string]model.EnvKeyStatus),
		Findings:   make([]model.Finding, 0),
	}

	for _, adapter := range adapters.Registry() {
		if adapter.ID() != model.EcoCommon && !slices.Contains(activeEcos, adapter.ID()) {
			continue
		}
		detected, err := adapter.Detect(disc.RootDir)
		if err != nil {
			return merged, fmt.Errorf("detect %s: %w", adapter.ID(), err)
		}
		if !detected {
			continue
		}
		res, err := adapter.Inspect(ctx, disc.RootDir, cfg)
		if err != nil {
			return merged, fmt.Errorf("inspect %s: %w", adapter.ID(), err)
		}
		for k, v := range res.Runtimes {
			merged.Runtimes[k] = v
		}
		for k, v := range res.Extensions {
			merged.Extensions[k] = v
		}
		for k, v := range res.EnvKeys {
			merged.EnvKeys[k] = v
		}
		merged.Findings = append(merged.Findings, res.Findings...)
	}
	return merged, nil
}

var checkCmd = &cobra.Command{
	Use:   "check",
	Short: "Inspect project manifests, environment readiness, and baseline hygiene",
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
		insp, err := runInspection(ctx, disc, cfg, activeEcos)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		exitCode := cfg.ExitCode(insp.Findings, flagStrict)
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
				Runtimes:    insp.Runtimes,
				Extensions:  insp.Extensions,
				EnvKeys:     insp.EnvKeys,
				Findings:    insp.Findings,
			})
			renderErr = report.RenderJSON(w, snap)
		case "html":
			renderErr = report.RenderHTML(w, report.HTMLInput{
				Title:       "Environment Check",
				ProjectName: disc.ProjectName,
				Ecosystems:  activeEcos,
				Host:        host,
				ToolVersion: "v" + Version,
				ExitCode:    exitCode,
				Runtimes:    insp.Runtimes,
				Extensions:  insp.Extensions,
				EnvKeys:     insp.EnvKeys,
				Findings:    insp.Findings,
			})
		default:
			noColor := shouldDisableColor(w, flagOut)
			renderErr = report.RenderTerminalWithExit(
				w,
				disc.ProjectName,
				activeEcos,
				host,
				"v"+Version,
				insp.Findings,
				noColor,
				exitCode,
			)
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
	rootCmd.AddCommand(checkCmd)
}