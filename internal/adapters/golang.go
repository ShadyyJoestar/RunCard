package adapters

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/model"
)

type GoAdapter struct{}

func NewGoAdapter() *GoAdapter {
	return &GoAdapter{}
}

func (a *GoAdapter) ID() model.Ecosystem {
	return model.EcoGo
}

func (a *GoAdapter) Detect(rootDir string) (bool, error) {
	return len(findManifestDirs(rootDir, nil, "go.mod")) > 0, nil
}

func (a *GoAdapter) Inspect(ctx context.Context, rootDir string, cfg config.Config) (Result, error) {
	res := NewResult()
	dirs := findManifestDirs(rootDir, cfg.IgnorePaths, "go.mod")
	if len(dirs) == 0 {
		return res, nil
	}

	goSem, goVer, goFound := detectGoRuntime(ctx, rootDir, &res)
	if goFound {
		inspectGoEnv(ctx, rootDir, &res)
	}

	for _, relDir := range dirs {
		inspectGoProject(rootDir, relDir, goSem, goVer, goFound, &res)
	}
	return res, nil
}

func detectGoRuntime(ctx context.Context, rootDir string, res *Result) (semver, string, bool) {
	if _, err := exec.LookPath("go"); err != nil {
		res.Runtimes["go"] = model.RuntimeInfo{
			Tool:    "go",
			Version: "not found",
			Status:  model.StatusFail,
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-GO-001",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoGo,
			Severity:  model.SevHigh,
			Status:    model.StatusFail,
			Title:     "Go toolchain not found",
			Message:   "go.mod was detected, but the 'go' binary is not available in PATH.",
			Fix:       "Install Go from https://go.dev/dl/ (or run 'winget install GoLang.Go') and restart your terminal.",
			Source:    "adapter",
		})
		return semver{}, "", false
	}

	out, _, err := RunCommand(ctx, rootDir, DefaultCommandTimeout, "go", "version")
	if err != nil {
		res.Runtimes["go"] = model.RuntimeInfo{
			Tool:    "go",
			Version: "error",
			Status:  model.StatusFail,
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-GO-001",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoGo,
			Severity:  model.SevHigh,
			Status:    model.StatusFail,
			Title:     "Failed to execute 'go version'",
			Message:   fmt.Sprintf("Go binary exists but version check failed: %v", err),
			Fix:       "Reinstall Go from https://go.dev/dl/ and verify PATH.",
			Source:    "adapter",
		})
		return semver{}, "", false
	}

	sv, _, verStr, ok := parseVersionParts(out)
	if !ok {
		res.Runtimes["go"] = model.RuntimeInfo{
			Tool:    "go",
			Version: out,
			Status:  model.StatusFail,
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-GO-001",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoGo,
			Severity:  model.SevHigh,
			Status:    model.StatusFail,
			Title:     "Could not parse Go version",
			Message:   fmt.Sprintf("Unexpected output from 'go version': %s", out),
			Fix:       "Verify 'go version' returns a string like 'go version go1.27.5 windows/amd64'.",
			Source:    "adapter",
		})
		return semver{}, "", false
	}

	res.Runtimes["go"] = model.RuntimeInfo{
		Tool:    "go",
		Version: verStr,
		Status:  model.StatusPass,
	}
	res.Findings = append(res.Findings, model.Finding{
		ID:        "ENV-GO-001",
		Category:  model.CatEnvironment,
		Ecosystem: model.EcoGo,
		Severity:  model.SevInfo,
		Status:    model.StatusPass,
		Title:     fmt.Sprintf("Go %s detected", verStr),
		Message:   "Go toolchain is installed and responsive.",
		Fix:       "No action needed.",
		Source:    "adapter",
	})
	return sv, verStr, true
}

func inspectGoEnv(ctx context.Context, rootDir string, res *Result) {
	out, _, err := RunCommand(ctx, rootDir, DefaultCommandTimeout, "go", "env", "GOOS", "GOARCH", "CGO_ENABLED")
	if err != nil || out == "" {
		return
	}
	lines := strings.Split(out, "\n")
	if len(lines) < 3 {
		return
	}
	goos := strings.TrimSpace(lines[0])
	goarch := strings.TrimSpace(lines[1])
	cgo := strings.TrimSpace(lines[2])

	res.Findings = append(res.Findings, model.Finding{
		ID:        "ENV-GO-003",
		Category:  model.CatEnvironment,
		Ecosystem: model.EcoGo,
		Severity:  model.SevInfo,
		Status:    model.StatusPass,
		Title:     fmt.Sprintf("Go build env: GOOS=%s GOARCH=%s CGO_ENABLED=%s", goos, goarch, cgo),
		Message:   "Recorded Go target environment for cross-machine build comparisons.",
		Fix:       "No action needed.",
		Source:    "adapter",
	})
}

func inspectGoProject(
	rootDir string,
	relDir string,
	goSem semver,
	goVer string,
	goFound bool,
	res *Result,
) {
	absDir := filepath.Join(rootDir, filepath.FromSlash(relDir))
	modPath := filepath.Join(absDir, "go.mod")
	modLabel := relFile(relDir, "go.mod")

	goDirective, hasRequire, err := parseGoMod(modPath)
	if err != nil {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "CFG-GO-000",
			Category:  model.CatConfig,
			Ecosystem: model.EcoGo,
			Severity:  model.SevWarn,
			Status:    model.StatusWarn,
			Title:     "Could not read go.mod",
			Message:   fmt.Sprintf("Failed to read %s: %v", modLabel, err),
			Fix:       "Check file permissions for go.mod.",
			File:      modLabel,
			Source:    "adapter",
		})
		return
	}

	if goDirective != "" && goFound {
		info := res.Runtimes["go"]
		req := ">=" + goDirective
		if info.Required == "" {
			info.Required = goDirective
		}
		ok, supported := checkVersionConstraint(goSem, req)
		if supported && !ok {
			info.Status = model.StatusFail
			res.Findings = append(res.Findings, model.Finding{
				ID:        "ENV-GO-002",
				Category:  model.CatEnvironment,
				Ecosystem: model.EcoGo,
				Severity:  model.SevHigh,
				Status:    model.StatusFail,
				Title:     fmt.Sprintf("Go version mismatch: %s (go.mod requires >=%s)", goVer, goDirective),
				Message:   fmt.Sprintf("%s declares 'go %s', newer than local Go %s.", modLabel, goDirective, goVer),
				Fix:       fmt.Sprintf("Upgrade Go to %s+ from https://go.dev/dl/ or enable automatic Go toolchain download.", goDirective),
				File:      modLabel,
				Source:    "adapter",
			})
		} else if supported {
			res.Findings = append(res.Findings, model.Finding{
				ID:        "ENV-GO-002",
				Category:  model.CatEnvironment,
				Ecosystem: model.EcoGo,
				Severity:  model.SevInfo,
				Status:    model.StatusPass,
				Title:     fmt.Sprintf("Go %s satisfies %s (%s)", goVer, modLabel, goDirective),
				Message:   "Local Go version meets the module directive.",
				Fix:       "No action needed.",
				File:      modLabel,
				Source:    "adapter",
			})
		}
		res.Runtimes["go"] = info
	}

	if hasRequire && !fileExists(filepath.Join(absDir, "go.sum")) {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "DEP-GO-001",
			Category:  model.CatDependency,
			Ecosystem: model.EcoGo,
			Severity:  model.SevWarn,
			Status:    model.StatusWarn,
			Title:     fmt.Sprintf("Missing go.sum for %s", modLabel),
			Message:   "go.mod declares external requirements, but go.sum checksums are missing.",
			Fix:       fmt.Sprintf("Run '%s' to restore module checksums.", cdPrefix(relDir, "go mod tidy")),
			File:      relFile(relDir, "go.sum"),
			Source:    "adapter",
		})
	} else if hasRequire {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "DEP-GO-001",
			Category:  model.CatDependency,
			Ecosystem: model.EcoGo,
			Severity:  model.SevInfo,
			Status:    model.StatusPass,
			Title:     fmt.Sprintf("go.sum present for %s", modLabel),
			Message:   "Module checksum file exists.",
			Fix:       "No action needed.",
			File:      relFile(relDir, "go.sum"),
			Source:    "adapter",
		})
	}
}

func parseGoMod(path string) (goDirective string, hasRequire bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", false, err
	}
	defer f.Close()

	inRequireBlock := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		if inRequireBlock {
			if line == ")" {
				inRequireBlock = false
				continue
			}
			hasRequire = true
			continue
		}

		if strings.HasPrefix(line, "go ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				goDirective = strings.TrimSpace(fields[1])
			}
			continue
		}

		if strings.HasPrefix(line, "require") {
			if strings.Contains(line, "(") {
				after := strings.TrimSpace(line[strings.Index(line, "(")+1:])
				if strings.Contains(after, ")") {
					inside := strings.TrimSpace(after[:strings.Index(after, ")")])
					if inside != "" {
						hasRequire = true
					}
					continue
				}
				if after != "" {
					hasRequire = true
				}
				inRequireBlock = true
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				hasRequire = true
			}
		}
	}
	return goDirective, hasRequire, scanner.Err()
}