package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ShadyyJoestar/RunCard/internal/adapters"
	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/model"
)

const auditCommandTimeout = 60 * time.Second

func runAudit(
	ctx context.Context,
	absRoot string,
	cfg config.Config,
	ecos []model.Ecosystem,
) []model.Finding {
	ecoFilter := buildEcosystemFilter(ecos)
	wants := func(eco model.Ecosystem) bool {
		if len(ecoFilter) == 0 {
			return true
		}
		_, ok := ecoFilter[eco]
		return ok
	}

	findings := make([]model.Finding, 0)
	if wants(model.EcoNode) {
		findings = append(findings, auditNodeProjects(ctx, absRoot, cfg.IgnorePaths)...)
	}
	if wants(model.EcoPython) {
		findings = append(findings, auditPythonProjects(ctx, absRoot, cfg.IgnorePaths)...)
	}
	if wants(model.EcoPHP) {
		findings = append(findings, auditPHPProjects(ctx, absRoot, cfg.IgnorePaths)...)
	}
	if wants(model.EcoGo) {
		findings = append(findings, auditGoProjects(ctx, absRoot, cfg.IgnorePaths)...)
	}
	return findings
}

func auditNodeProjects(ctx context.Context, absRoot string, ignorePaths []string) []model.Finding {
	dirs := findAuditDirs(absRoot, ignorePaths, "package-lock.json")
	if len(dirs) == 0 {
		return nil
	}
	if _, err := exec.LookPath("npm"); err != nil {
		return []model.Finding{{
			ID:        "AUD-NODE-001",
			Category:  model.CatSecurity,
			Ecosystem: model.EcoNode,
			Severity:  model.SevInfo,
			Status:    model.StatusSkipped,
			Title:     "Skipped npm audit (npm not found in PATH)",
			Message:   "package-lock.json was found, but the npm CLI is unavailable.",
			Fix:       "Install Node.js/npm and re-run with --audit.",
			Source:    "audit",
		}}
	}

	out := make([]model.Finding, 0, len(dirs))
	for _, relDir := range dirs {
		workDir := filepath.Join(absRoot, filepath.FromSlash(relDir))
		loc := relManifest(relDir, "package-lock.json")
		stdout, _, err := adapters.RunCommand(ctx, workDir, auditCommandTimeout, "npm", "audit", "--json")

		var payload struct {
			Metadata struct {
				Vulnerabilities struct {
					Info     int `json:"info"`
					Low      int `json:"low"`
					Moderate int `json:"moderate"`
					High     int `json:"high"`
					Critical int `json:"critical"`
					Total    int `json:"total"`
				} `json:"vulnerabilities"`
			} `json:"metadata"`
		}
		if jsonErr := json.Unmarshal([]byte(stdout), &payload); jsonErr != nil || stdout == "" {
			msg := auditFailureMessage("npm audit", err)
			out = append(out, model.Finding{
				ID:        "AUD-NODE-001",
				Category:  model.CatSecurity,
				Ecosystem: model.EcoNode,
				Severity:  model.SevInfo,
				Status:    model.StatusSkipped,
				Title:     "Skipped npm audit (offline or unexpected output)",
				Message:   msg,
				Fix:       "Ensure internet access is available and run 'npm audit' manually.",
				File:      loc,
				Source:    "audit",
			})
			continue
		}

		v := payload.Metadata.Vulnerabilities
		if v.Total == 0 {
			out = append(out, model.Finding{
				ID:        "AUD-NODE-001",
				Category:  model.CatSecurity,
				Ecosystem: model.EcoNode,
				Severity:  model.SevInfo,
				Status:    model.StatusPass,
				Title:     "npm audit reported 0 known vulnerabilities",
				Message:   fmt.Sprintf("No dependency advisories reported for %s.", loc),
				Fix:       "No action needed.",
				File:      loc,
				Source:    "audit",
			})
			continue
		}

		sev := model.SevWarn
		status := model.StatusWarn
		if v.Critical > 0 {
			sev = model.SevCritical
			status = model.StatusFail
		} else if v.High > 0 {
			sev = model.SevHigh
			status = model.StatusFail
		}
		out = append(out, model.Finding{
			ID:        "AUD-NODE-001",
			Category:  model.CatSecurity,
			Ecosystem: model.EcoNode,
			Severity:  sev,
			Status:    status,
			Title:     fmt.Sprintf("npm audit found %d vulnerable dependencies (%d critical, %d high)", v.Total, v.Critical, v.High),
			Message:   fmt.Sprintf("Counts: critical=%d, high=%d, moderate=%d, low=%d, info=%d.", v.Critical, v.High, v.Moderate, v.Low, v.Info),
			Fix:       "Review 'npm audit' and update affected packages (avoid blindly running --force without testing).",
			File:      loc,
			Source:    "audit",
		})
	}
	return out
}

func auditPythonProjects(ctx context.Context, absRoot string, ignorePaths []string) []model.Finding {
	dirs := findAuditDirs(absRoot, ignorePaths, "requirements.txt")
	if len(dirs) == 0 {
		return nil
	}
	if _, err := exec.LookPath("pip-audit"); err != nil {
		return []model.Finding{{
			ID:        "AUD-PY-001",
			Category:  model.CatSecurity,
			Ecosystem: model.EcoPython,
			Severity:  model.SevInfo,
			Status:    model.StatusSkipped,
			Title:     "Skipped pip-audit (pip-audit not installed)",
			Message:   "requirements.txt was found, but the optional 'pip-audit' binary is not in PATH.",
			Fix:       "Install with 'pip install pip-audit' and re-run with --audit.",
			Source:    "audit",
		}}
	}

	out := make([]model.Finding, 0, len(dirs))
	for _, relDir := range dirs {
		workDir := filepath.Join(absRoot, filepath.FromSlash(relDir))
		loc := relManifest(relDir, "requirements.txt")
		stdout, _, err := adapters.RunCommand(ctx, workDir, auditCommandTimeout, "pip-audit", "-f", "json", "-r", "requirements.txt")

		vulnCount, ok := countPipAuditVulns(stdout)
		if !ok {
			msg := auditFailureMessage("pip-audit", err)
			out = append(out, model.Finding{
				ID:        "AUD-PY-001",
				Category:  model.CatSecurity,
				Ecosystem: model.EcoPython,
				Severity:  model.SevInfo,
				Status:    model.StatusSkipped,
				Title:     "Skipped pip-audit (offline or unexpected output)",
				Message:   msg,
				Fix:       "Run 'pip-audit -r requirements.txt' manually with internet access.",
				File:      loc,
				Source:    "audit",
			})
			continue
		}

		if vulnCount == 0 {
			out = append(out, model.Finding{
				ID:        "AUD-PY-001",
				Category:  model.CatSecurity,
				Ecosystem: model.EcoPython,
				Severity:  model.SevInfo,
				Status:    model.StatusPass,
				Title:     "pip-audit reported 0 known vulnerabilities",
				Message:   fmt.Sprintf("No known advisories found for %s.", loc),
				Fix:       "No action needed.",
				File:      loc,
				Source:    "audit",
			})
			continue
		}

		out = append(out, model.Finding{
			ID:        "AUD-PY-001",
			Category:  model.CatSecurity,
			Ecosystem: model.EcoPython,
			Severity:  model.SevHigh,
			Status:    model.StatusFail,
			Title:     fmt.Sprintf("pip-audit found %d known vulnerability advisories", vulnCount),
			Message:   fmt.Sprintf("Vulnerable Python packages reported in %s.", loc),
			Fix:       "Run 'pip-audit -r requirements.txt' to inspect CVE IDs and upgrade affected packages.",
			File:      loc,
			Source:    "audit",
		})
	}
	return out
}

func countPipAuditVulns(stdout string) (int, bool) {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return 0, false
	}
	type depItem struct {
		Vulns []json.RawMessage `json:"vulns"`
	}
	if strings.HasPrefix(trimmed, "{") {
		var wrapped struct {
			Dependencies []depItem `json:"dependencies"`
		}
		if err := json.Unmarshal([]byte(trimmed), &wrapped); err != nil {
			return 0, false
		}
		total := 0
		for _, d := range wrapped.Dependencies {
			total += len(d.Vulns)
		}
		return total, true
	}
	var arr []depItem
	if err := json.Unmarshal([]byte(trimmed), &arr); err != nil {
		return 0, false
	}
	total := 0
	for _, d := range arr {
		total += len(d.Vulns)
	}
	return total, true
}

func auditPHPProjects(ctx context.Context, absRoot string, ignorePaths []string) []model.Finding {
	dirs := findAuditDirs(absRoot, ignorePaths, "composer.lock")
	if len(dirs) == 0 {
		return nil
	}
	if _, err := exec.LookPath("composer"); err != nil {
		return []model.Finding{{
			ID:        "AUD-PHP-001",
			Category:  model.CatSecurity,
			Ecosystem: model.EcoPHP,
			Severity:  model.SevInfo,
			Status:    model.StatusSkipped,
			Title:     "Skipped composer audit (composer not found in PATH)",
			Message:   "composer.lock was found, but the Composer CLI is unavailable.",
			Fix:       "Install Composer and re-run with --audit.",
			Source:    "audit",
		}}
	}

	out := make([]model.Finding, 0, len(dirs))
	for _, relDir := range dirs {
		workDir := filepath.Join(absRoot, filepath.FromSlash(relDir))
		loc := relManifest(relDir, "composer.lock")
		stdout, _, err := adapters.RunCommand(ctx, workDir, auditCommandTimeout, "composer", "audit", "--format=json")

		var payload struct {
			Advisories map[string][]json.RawMessage `json:"advisories"`
		}
		if jsonErr := json.Unmarshal([]byte(stdout), &payload); jsonErr != nil || stdout == "" {
			msg := auditFailureMessage("composer audit", err)
			out = append(out, model.Finding{
				ID:        "AUD-PHP-001",
				Category:  model.CatSecurity,
				Ecosystem: model.EcoPHP,
				Severity:  model.SevInfo,
				Status:    model.StatusSkipped,
				Title:     "Skipped composer audit (offline or unexpected output)",
				Message:   msg,
				Fix:       "Ensure internet access is available and run 'composer audit' manually.",
				File:      loc,
				Source:    "audit",
			})
			continue
		}

		total := 0
		for _, list := range payload.Advisories {
			total += len(list)
		}
		if total == 0 {
			out = append(out, model.Finding{
				ID:        "AUD-PHP-001",
				Category:  model.CatSecurity,
				Ecosystem: model.EcoPHP,
				Severity:  model.SevInfo,
				Status:    model.StatusPass,
				Title:     "composer audit reported 0 known advisories",
				Message:   fmt.Sprintf("No known security advisories found for %s.", loc),
				Fix:       "No action needed.",
				File:      loc,
				Source:    "audit",
			})
			continue
		}

		out = append(out, model.Finding{
			ID:        "AUD-PHP-001",
			Category:  model.CatSecurity,
			Ecosystem: model.EcoPHP,
			Severity:  model.SevHigh,
			Status:    model.StatusFail,
			Title:     fmt.Sprintf("composer audit found %d security advisories", total),
			Message:   fmt.Sprintf("Affected PHP packages reported in %s.", loc),
			Fix:       "Run 'composer audit' for CVE details and update the affected packages via Composer.",
			File:      loc,
			Source:    "audit",
		})
	}
	return out
}

func auditGoProjects(ctx context.Context, absRoot string, ignorePaths []string) []model.Finding {
	dirs := findAuditDirs(absRoot, ignorePaths, "go.mod")
	if len(dirs) == 0 {
		return nil
	}
	if _, err := exec.LookPath("govulncheck"); err != nil {
		return []model.Finding{{
			ID:        "AUD-GO-001",
			Category:  model.CatSecurity,
			Ecosystem: model.EcoGo,
			Severity:  model.SevInfo,
			Status:    model.StatusSkipped,
			Title:     "Skipped govulncheck (govulncheck not installed)",
			Message:   "go.mod was found, but the optional 'govulncheck' binary is not in PATH.",
			Fix:       "Install with 'go install golang.org/x/vuln/cmd/govulncheck@latest' and re-run with --audit.",
			Source:    "audit",
		}}
	}

	out := make([]model.Finding, 0, len(dirs))
	for _, relDir := range dirs {
		workDir := filepath.Join(absRoot, filepath.FromSlash(relDir))
		loc := relManifest(relDir, "go.mod")
		stdout, _, err := adapters.RunCommand(ctx, workDir, auditCommandTimeout, "govulncheck", "-json", "./...")

		vulnCount, ok := countGoVulnCheck(stdout)
		if !ok {
			msg := auditFailureMessage("govulncheck", err)
			out = append(out, model.Finding{
				ID:        "AUD-GO-001",
				Category:  model.CatSecurity,
				Ecosystem: model.EcoGo,
				Severity:  model.SevInfo,
				Status:    model.StatusSkipped,
				Title:     "Skipped govulncheck (offline or unexpected output)",
				Message:   msg,
				Fix:       "Run 'govulncheck ./...' manually with internet access.",
				File:      loc,
				Source:    "audit",
			})
			continue
		}

		if vulnCount == 0 {
			out = append(out, model.Finding{
				ID:        "AUD-GO-001",
				Category:  model.CatSecurity,
				Ecosystem: model.EcoGo,
				Severity:  model.SevInfo,
				Status:    model.StatusPass,
				Title:     "govulncheck reported 0 reachable vulnerabilities",
				Message:   fmt.Sprintf("No known Go vulnerabilities reported for %s.", loc),
				Fix:       "No action needed.",
				File:      loc,
				Source:    "audit",
			})
			continue
		}

		out = append(out, model.Finding{
			ID:        "AUD-GO-001",
			Category:  model.CatSecurity,
			Ecosystem: model.EcoGo,
			Severity:  model.SevHigh,
			Status:    model.StatusFail,
			Title:     fmt.Sprintf("govulncheck found %d vulnerability advisories", vulnCount),
			Message:   fmt.Sprintf("Vulnerable Go dependencies reported for %s.", loc),
			Fix:       "Run 'govulncheck ./...' to inspect affected symbols and update the required modules.",
			File:      loc,
			Source:    "audit",
		})
	}
	return out
}

func countGoVulnCheck(stdout string) (int, bool) {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return 0, false
	}
	dec := json.NewDecoder(bytes.NewBufferString(trimmed))
	seen := make(map[string]struct{})
	parsedAny := false
	for {
		var entry struct {
			Finding *struct {
				OSV string `json:"osv"`
			} `json:"finding"`
		}
		err := dec.Decode(&entry)
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, false
		}
		parsedAny = true
		if entry.Finding != nil && entry.Finding.OSV != "" {
			seen[entry.Finding.OSV] = struct{}{}
		}
	}
	return len(seen), parsedAny
}

func findAuditDirs(absRoot string, ignorePaths []string, fileName string) []string {
	ignoreSet := buildIgnoreSet(ignorePaths)
	seen := make(map[string]struct{})
	_ = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil || d == nil {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		rel, relErr := filepath.Rel(absRoot, path)
		if relErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			if relSlash != "." {
				if _, skip := ignoreSet[d.Name()]; skip {
					return filepath.SkipDir
				}
				if _, skip := ignoreSet[relSlash]; skip {
					return filepath.SkipDir
				}
				if strings.Count(relSlash, "/") >= 2 {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if d.Name() == fileName {
			dir := filepath.ToSlash(filepath.Dir(rel))
			seen[dir] = struct{}{}
		}
		return nil
	})
	dirs := make([]string, 0, len(seen))
	for d := range seen {
		dirs = append(dirs, d)
	}
	slices.Sort(dirs)
	return dirs
}

func relManifest(relDir, fileName string) string {
	if relDir == "." || relDir == "" {
		return fileName
	}
	return relDir + "/" + fileName
}

func auditFailureMessage(tool string, err error) string {
	// External package managers may echo credential-bearing registry URLs,
	// command arguments, or environment data to stderr. Never copy raw process
	// diagnostics into findings, JSON snapshots, or HTML reports.
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Sprintf("%s timed out. Raw process diagnostics were omitted to prevent accidental credential disclosure.", tool)
	case errors.Is(err, context.Canceled):
		return fmt.Sprintf("%s was cancelled. Raw process diagnostics were omitted to prevent accidental credential disclosure.", tool)
	case err != nil:
		return fmt.Sprintf("%s failed or returned unexpected output. Raw process diagnostics were omitted to prevent accidental credential disclosure.", tool)
	default:
		return fmt.Sprintf("%s returned output that did not match the expected JSON format.", tool)
	}
}
