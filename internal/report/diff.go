package report

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/model"
)

func RenderDiffTerminal(
	w io.Writer,
	diff model.DiffResult,
	toolVersion string,
	onlyChanges bool,
	noColor bool,
	exitCode int,
) error {
	line := strings.Repeat("-", 73)
	if _, err := fmt.Fprintf(w, "RunCard %s — Snapshot Diff\n", toolVersion); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(
		w,
		"Baseline: %s (%s)  ->  Target: %s (%s)\n",
		diff.BaselineLabel, diff.OSDiff.A, diff.TargetLabel, diff.OSDiff.B,
	); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, line); err != nil {
		return err
	}

	if diff.MachineChanged {
		badge := formatBadge(model.StatusWarn, noColor)
		if _, err := fmt.Fprintf(w, "%s OS/arch changed: %s -> %s\n", badge, diff.OSDiff.A, diff.OSDiff.B); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w, "       Note: Cross-OS setups often hit filename case-sensitivity and CRLF/LF differences."); err != nil {
			return err
		}
	}

	runtimeMismatches := 0
	if len(diff.Runtimes) > 0 {
		if _, err := fmt.Fprintln(w, "\nRuntimes:"); err != nil {
			return err
		}
		for _, r := range diff.Runtimes {
			status := model.StatusPass
			detail := fmt.Sprintf("%s == %s", r.AVersion, r.BVersion)
			switch r.Status {
			case "mismatch":
				status = model.StatusFail
				runtimeMismatches++
				detail = fmt.Sprintf("%s -> %s (mismatch)", r.AVersion, r.BVersion)
			case "only_a":
				status = model.StatusWarn
				runtimeMismatches++
				detail = fmt.Sprintf("%s -> missing in %s", r.AVersion, diff.TargetLabel)
			case "only_b":
				status = model.StatusSkipped
				detail = fmt.Sprintf("not in %s -> %s", diff.BaselineLabel, r.BVersion)
			}
			if r.ARequired != "" || r.BRequired != "" {
				detail += fmt.Sprintf(" (requires %q -> %q)", r.ARequired, r.BRequired)
			}
			if r.AStatus != "" || r.BStatus != "" {
				detail += fmt.Sprintf(" [status %s -> %s]", r.AStatus, r.BStatus)
			}
			if _, err := fmt.Fprintf(w, "  %s %-12s %s\n", formatBadge(status, noColor), r.Tool, detail); err != nil {
				return err
			}
		}
	}

	missingExtCount := 0
	if len(diff.Extensions) > 0 {
		ecos := make([]string, 0, len(diff.Extensions))
		for eco := range diff.Extensions {
			ecos = append(ecos, eco)
		}
		slices.Sort(ecos)

		if _, err := fmt.Fprintln(w, "\nExtensions:"); err != nil {
			return err
		}
		for _, eco := range ecos {
			ext := diff.Extensions[eco]
			missingExtCount += len(ext.MissingInB)
			if len(ext.MissingInB) > 0 {
				if _, err := fmt.Fprintf(
					w,
					"  %s %-12s missing in %s: %s\n",
					formatBadge(model.StatusFail, noColor),
					eco,
					diff.TargetLabel,
					strings.Join(ext.MissingInB, ", "),
				); err != nil {
					return err
				}
			}
			if len(ext.ExtraInB) > 0 {
				if _, err := fmt.Fprintf(
					w,
					"  %s %-12s extra in %s: %s\n",
					formatBadge(model.StatusWarn, noColor),
					eco,
					diff.TargetLabel,
					strings.Join(ext.ExtraInB, ", "),
				); err != nil {
					return err
				}
			}
			if len(ext.MissingInB) == 0 && len(ext.ExtraInB) == 0 && !onlyChanges {
				if _, err := fmt.Fprintf(
					w,
					"  %s %-12s %d common (identical)\n",
					formatBadge(model.StatusPass, noColor),
					eco,
					len(ext.Common),
				); err != nil {
					return err
				}
			}
		}
	}

	envRegressed := 0
	if len(diff.EnvKeys) > 0 {
		if _, err := fmt.Fprintln(w, "\nEnv Keys (status only):"); err != nil {
			return err
		}
		for _, e := range diff.EnvKeys {
			status := model.StatusPass
			switch e.Change {
			case "regressed":
				status = model.StatusFail
				envRegressed++
			case "improved":
				status = model.StatusPass
			default:
				status = model.StatusSkipped
			}
			if _, err := fmt.Fprintf(w, "  %s %-24s %s -> %s (%s)\n", formatBadge(status, noColor), e.Key, e.A, e.B, e.Change); err != nil {
				return err
			}
		}
	}

	if len(diff.Findings.Added) > 0 {
		if _, err := fmt.Fprintf(w, "\nNew Findings in %s (%d):\n", diff.TargetLabel, len(diff.Findings.Added)); err != nil {
			return err
		}
		for _, f := range diff.Findings.Added {
			if _, err := fmt.Fprintf(w, "  %s %-13s %s\n", formatBadge(f.Status, noColor), f.ID, f.Title); err != nil {
				return err
			}
			if f.Status == model.StatusWarn || f.Status == model.StatusFail {
				if locLine := formatFindingLocation(f); locLine != "" {
					if _, err := fmt.Fprintf(w, "         %s\n", locLine); err != nil {
						return err
					}
				}
				if _, err := fmt.Fprintf(w, "         Fix: %s\n", f.Fix); err != nil {
					return err
				}
			}
		}
	}

	if len(diff.Findings.Resolved) > 0 {
		if _, err := fmt.Fprintf(w, "\nResolved Findings (%d):\n", len(diff.Findings.Resolved)); err != nil {
			return err
		}
		for _, f := range diff.Findings.Resolved {
			if _, err := fmt.Fprintf(w, "  %s %-13s %s\n", formatBadge(model.StatusPass, noColor), f.ID, f.Title); err != nil {
				return err
			}
		}
	}

	if !onlyChanges && len(diff.Findings.Unchanged) > 0 {
		if _, err := fmt.Fprintf(w, "\nUnchanged Findings: %d\n", len(diff.Findings.Unchanged)); err != nil {
			return err
		}
	}

	if _, err := fmt.Fprintln(w, "\n"+line); err != nil {
		return err
	}
	_, err := fmt.Fprintf(
		w,
		"Summary: %d runtime drift · %d missing ext · %d env regressed · %d added · %d resolved  |  Exit Code: %d\n",
		runtimeMismatches, missingExtCount, envRegressed, len(diff.Findings.Added), len(diff.Findings.Resolved), exitCode,
	)
	return err
}
