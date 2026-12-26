package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/model"
)

const (
	ansiReset  = "\x1b[0m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiRed    = "\x1b[31m"
	ansiGray   = "\x1b[90m"
)

func Summarize(findings []model.Finding) model.SnapshotSummary {
	var sum model.SnapshotSummary
	for _, f := range findings {
		switch f.Status {
		case model.StatusPass:
			sum.Pass++
		case model.StatusWarn:
			sum.Warn++
		case model.StatusFail:
			sum.Fail++
		case model.StatusSkipped:
			sum.Skipped++
		}
	}
	return sum
}

func RenderTerminal(
	w io.Writer,
	projectName string,
	ecosystems []model.Ecosystem,
	host string,
	toolVersion string,
	findings []model.Finding,
	noColor bool,
) error {
	sum := Summarize(findings)
	exitCode := 0
	if sum.Fail > 0 {
		exitCode = 1
	}
	return RenderTerminalWithExit(w, projectName, ecosystems, host, toolVersion, findings, noColor, exitCode)
}

func RenderTerminalWithExit(
	w io.Writer,
	projectName string,
	ecosystems []model.Ecosystem,
	host string,
	toolVersion string,
	findings []model.Finding,
	noColor bool,
	exitCode int,
) error {
	return RenderTerminalWithTitle(
		w,
		"Environment Check",
		projectName,
		ecosystems,
		host,
		toolVersion,
		findings,
		noColor,
		exitCode,
	)
}

func RenderTerminalWithTitle(
	w io.Writer,
	title string,
	projectName string,
	ecosystems []model.Ecosystem,
	host string,
	toolVersion string,
	findings []model.Finding,
	noColor bool,
	exitCode int,
) error {
	reportTitle := strings.TrimSpace(title)
	if reportTitle == "" {
		reportTitle = "Environment Check"
	}

	ecoNames := make([]string, 0, len(ecosystems))
	for _, eco := range ecosystems {
		ecoNames = append(ecoNames, string(eco))
	}
	ecoLabel := "none detected (common only)"
	if len(ecoNames) > 0 {
		ecoLabel = strings.Join(ecoNames, ", ")
	}

	line := strings.Repeat("-", 73)
	if _, err := fmt.Fprintf(w, "RunCard %s — %s\n", toolVersion, reportTitle); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Project: %s  |  Ecosystems: %s  |  Host: %s\n", projectName, ecoLabel, host); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, line); err != nil {
		return err
	}

	for _, f := range findings {
		badge := formatBadge(f.Status, noColor)
		if _, err := fmt.Fprintf(w, "%s %-13s %s\n", badge, f.ID, f.Title); err != nil {
			return err
		}
		if f.Status == model.StatusWarn || f.Status == model.StatusFail {
			if locLine := formatFindingLocation(f); locLine != "" {
				if _, err := fmt.Fprintf(w, "       %s\n", locLine); err != nil {
					return err
				}
			}
			if _, err := fmt.Fprintf(w, "       Why: %s\n", f.Message); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "       Fix: %s\n", f.Fix); err != nil {
				return err
			}
		}
	}

	sum := Summarize(findings)
	if _, err := fmt.Fprintln(w, line); err != nil {
		return err
	}
	_, err := fmt.Fprintf(
		w,
		"Summary: %d pass · %d warn · %d fail · %d skipped  |  Exit Code: %d\n",
		sum.Pass, sum.Warn, sum.Fail, sum.Skipped, exitCode,
	)
	return err
}

func formatFindingLocation(f model.Finding) string {
	loc := strings.TrimSpace(f.File)
	if loc != "" && f.Line > 0 {
		loc = fmt.Sprintf("%s:%d", loc, f.Line)
	}
	masked := strings.TrimSpace(f.MatchMasked)
	switch {
	case loc != "" && masked != "":
		return fmt.Sprintf("Loc: %s  |  Match: %s", loc, masked)
	case loc != "":
		return fmt.Sprintf("Loc: %s", loc)
	case masked != "":
		return fmt.Sprintf("Match: %s", masked)
	default:
		return ""
	}
}

func formatBadge(status model.CheckStatus, noColor bool) string {
	label := "[SKIP]"
	color := ansiGray
	switch status {
	case model.StatusPass:
		label = "[PASS]"
		color = ansiGreen
	case model.StatusWarn:
		label = "[WARN]"
		color = ansiYellow
	case model.StatusFail:
		label = "[FAIL]"
		color = ansiRed
	}
	if noColor {
		return label
	}
	return color + label + ansiReset
}