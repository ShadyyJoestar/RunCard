package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/model"
)

type NodeAdapter struct{}

type packageJSON struct {
	Name            string            `json:"name"`
	PackageManager  string            `json:"packageManager"`
	Engines         map[string]string `json:"engines"`
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

func NewNodeAdapter() *NodeAdapter {
	return &NodeAdapter{}
}

func (a *NodeAdapter) ID() model.Ecosystem {
	return model.EcoNode
}

func (a *NodeAdapter) Detect(rootDir string) (bool, error) {
	return len(findManifestDirs(rootDir, nil, "package.json")) > 0, nil
}

func (a *NodeAdapter) Inspect(ctx context.Context, rootDir string, cfg config.Config) (Result, error) {
	res := NewResult()
	dirs := findManifestDirs(rootDir, cfg.IgnorePaths, "package.json")
	if len(dirs) == 0 {
		return res, nil
	}

	nodeSem, nodeVer, nodeFound := detectNodeRuntime(ctx, rootDir, &res)
	for _, relDir := range dirs {
		inspectNodeProject(rootDir, relDir, nodeSem, nodeVer, nodeFound, &res)
	}
	return res, nil
}

func detectNodeRuntime(ctx context.Context, rootDir string, res *Result) (semver, string, bool) {
	if _, err := exec.LookPath("node"); err != nil {
		res.Runtimes["node"] = model.RuntimeInfo{
			Tool:    "node",
			Version: "not found",
			Status:  model.StatusFail,
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-NODE-001",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoNode,
			Severity:  model.SevHigh,
			Status:    model.StatusFail,
			Title:     "Node.js runtime not found",
			Message:   "package.json was detected, but the 'node' binary is not available in PATH.",
			Fix:       "Install Node.js LTS from https://nodejs.org or manage versions with fnm/nvm.",
			Source:    "adapter",
		})
		return semver{}, "", false
	}

	out, _, err := RunCommand(ctx, rootDir, DefaultCommandTimeout, "node", "-v")
	if err != nil {
		res.Runtimes["node"] = model.RuntimeInfo{
			Tool:    "node",
			Version: "error",
			Status:  model.StatusFail,
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-NODE-001",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoNode,
			Severity:  model.SevHigh,
			Status:    model.StatusFail,
			Title:     "Failed to execute 'node -v'",
			Message:   fmt.Sprintf("Node.js binary exists but version check failed: %v", err),
			Fix:       "Reinstall Node.js LTS or verify PATH points to a valid installation.",
			Source:    "adapter",
		})
		return semver{}, "", false
	}

	sv, _, verStr, ok := parseVersionParts(out)
	if !ok {
		res.Runtimes["node"] = model.RuntimeInfo{
			Tool:    "node",
			Version: out,
			Status:  model.StatusFail,
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-NODE-001",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoNode,
			Severity:  model.SevHigh,
			Status:    model.StatusFail,
			Title:     "Could not parse Node.js version",
			Message:   fmt.Sprintf("Unexpected output from 'node -v': %s", out),
			Fix:       "Verify 'node -v' prints a standard version string such as v22.12.0.",
			Source:    "adapter",
		})
		return semver{}, "", false
	}

	res.Runtimes["node"] = model.RuntimeInfo{
		Tool:    "node",
		Version: verStr,
		Status:  model.StatusPass,
	}
	res.Findings = append(res.Findings, model.Finding{
		ID:        "ENV-NODE-001",
		Category:  model.CatEnvironment,
		Ecosystem: model.EcoNode,
		Severity:  model.SevInfo,
		Status:    model.StatusPass,
		Title:     fmt.Sprintf("Node.js v%s detected", verStr),
		Message:   "Node.js runtime is installed and responsive.",
		Fix:       "No action needed.",
		Source:    "adapter",
	})
	return sv, verStr, true
}

func inspectNodeProject(
	rootDir string,
	relDir string,
	nodeSem semver,
	nodeVer string,
	nodeFound bool,
	res *Result,
) {
	absDir := filepath.Join(rootDir, filepath.FromSlash(relDir))
	manifestFile := relFile(relDir, "package.json")

	raw, err := os.ReadFile(filepath.Join(absDir, "package.json"))
	if err != nil {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "CFG-NODE-000",
			Category:  model.CatConfig,
			Ecosystem: model.EcoNode,
			Severity:  model.SevWarn,
			Status:    model.StatusWarn,
			Title:     "Could not read package.json",
			Message:   fmt.Sprintf("Failed to read %s: %v", manifestFile, err),
			Fix:       "Check file permissions for package.json.",
			File:      manifestFile,
			Source:    "adapter",
		})
		return
	}

	var pkg packageJSON
	if err := json.Unmarshal(raw, &pkg); err != nil {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "CFG-NODE-000",
			Category:  model.CatConfig,
			Ecosystem: model.EcoNode,
			Severity:  model.SevWarn,
			Status:    model.StatusWarn,
			Title:     "Invalid JSON in package.json",
			Message:   fmt.Sprintf("Could not parse %s: %v", manifestFile, err),
			Fix:       "Fix JSON syntax errors in package.json and re-run check.",
			File:      manifestFile,
			Source:    "adapter",
		})
		return
	}

	if req := strings.TrimSpace(pkg.Engines["node"]); req != "" && nodeFound {
		info := res.Runtimes["node"]
		if info.Required == "" {
			info.Required = req
		}
		ok, supported := checkVersionConstraint(nodeSem, req)
		if !supported {
			res.Findings = append(res.Findings, model.Finding{
				ID:        "ENV-NODE-002",
				Category:  model.CatEnvironment,
				Ecosystem: model.EcoNode,
				Severity:  model.SevInfo,
				Status:    model.StatusSkipped,
				Title:     fmt.Sprintf("Skipped unsupported Node.js constraint '%s'", req),
				Message:   fmt.Sprintf("Constraint syntax in %s could not be evaluated deterministically.", manifestFile),
				Fix:       "Verify Node.js version manually against engines.node.",
				File:      manifestFile,
				Source:    "adapter",
			})
		} else if !ok {
			info.Status = model.StatusFail
			res.Findings = append(res.Findings, model.Finding{
				ID:        "ENV-NODE-002",
				Category:  model.CatEnvironment,
				Ecosystem: model.EcoNode,
				Severity:  model.SevHigh,
				Status:    model.StatusFail,
				Title:     fmt.Sprintf("Node.js version mismatch: v%s (requires %s)", nodeVer, req),
				Message:   fmt.Sprintf("%s requires engines.node '%s', but local runtime is v%s.", manifestFile, req, nodeVer),
				Fix:       "Switch Node.js version using nvm/fnm (for example: fnm use 20) or install a matching LTS release.",
				File:      manifestFile,
				Source:    "adapter",
			})
		} else {
			res.Findings = append(res.Findings, model.Finding{
				ID:        "ENV-NODE-002",
				Category:  model.CatEnvironment,
				Ecosystem: model.EcoNode,
				Severity:  model.SevInfo,
				Status:    model.StatusPass,
				Title:     fmt.Sprintf("Node.js v%s satisfies engines.node (%s)", nodeVer, req),
				Message:   fmt.Sprintf("Constraint declared in %s is met.", manifestFile),
				Fix:       "No action needed.",
				File:      manifestFile,
				Source:    "adapter",
			})
		}
		res.Runtimes["node"] = info
	}

	lockfiles := detectNodeLockfiles(absDir)
	if len(lockfiles) > 1 {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "CFG-NODE-001",
			Category:  model.CatConfig,
			Ecosystem: model.EcoNode,
			Severity:  model.SevWarn,
			Status:    model.StatusWarn,
			Title:     fmt.Sprintf("Multiple lockfiles detected (%s)", strings.Join(lockfiles, ", ")),
			Message:   "Mixed lockfiles can install different dependency versions across team laptops.",
			Fix:       "Remove unused lockfiles so the repository relies on a single package manager.",
			File:      manifestFile,
			Source:    "adapter",
		})
	}

	manager, hasLockfile := chooseNodePackageManager(pkg.PackageManager, lockfiles)
	if _, err := exec.LookPath(manager); err != nil {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-NODE-003",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoNode,
			Severity:  model.SevWarn,
			Status:    model.StatusWarn,
			Title:     fmt.Sprintf("Preferred package manager '%s' not found", manager),
			Message:   fmt.Sprintf("Project %s expects '%s' based on packageManager/lockfile.", manifestFile, manager),
			Fix:       fmt.Sprintf("Enable Corepack ('corepack enable') or install '%s'.", manager),
			File:      manifestFile,
			Source:    "adapter",
		})
	} else {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-NODE-003",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoNode,
			Severity:  model.SevInfo,
			Status:    model.StatusPass,
			Title:     fmt.Sprintf("Package manager '%s' available", manager),
			Message:   fmt.Sprintf("Ready to manage dependencies for %s.", manifestFile),
			Fix:       "No action needed.",
			File:      manifestFile,
			Source:    "adapter",
		})
	}

	if len(pkg.Dependencies) > 0 || len(pkg.DevDependencies) > 0 {
		localModules := dirExists(filepath.Join(absDir, "node_modules"))
		hoistedModules := relDir != "." && dirExists(filepath.Join(rootDir, "node_modules"))
		if !localModules && !hoistedModules {
			installCmd := nodeInstallCommand(manager, hasLockfile)
			res.Findings = append(res.Findings, model.Finding{
				ID:        "DEP-NODE-001",
				Category:  model.CatDependency,
				Ecosystem: model.EcoNode,
				Severity:  model.SevHigh,
				Status:    model.StatusFail,
				Title:     fmt.Sprintf("Missing node_modules for %s", manifestFile),
				Message:   "Dependencies are declared in package.json, but node_modules/ is not present.",
				Fix:       fmt.Sprintf("Run '%s'.", cdPrefix(relDir, installCmd)),
				File:      relFile(relDir, "node_modules"),
				Source:    "adapter",
			})
		} else {
			title := fmt.Sprintf("node_modules present for %s", manifestFile)
			msg := "Local dependency directory exists."
			fileRef := relFile(relDir, "node_modules")
			if !localModules && hoistedModules {
				title = fmt.Sprintf("Hoisted root node_modules present for %s", manifestFile)
				msg = "Workspace root node_modules/ directory exists."
				fileRef = "node_modules"
			}
			res.Findings = append(res.Findings, model.Finding{
				ID:        "DEP-NODE-001",
				Category:  model.CatDependency,
				Ecosystem: model.EcoNode,
				Severity:  model.SevInfo,
				Status:    model.StatusPass,
				Title:     title,
				Message:   msg,
				Fix:       "No action needed.",
				File:      fileRef,
				Source:    "adapter",
			})
		}
	}
}

func detectNodeLockfiles(absDir string) []string {
	candidates := []string{
		"package-lock.json",
		"pnpm-lock.yaml",
		"yarn.lock",
		"bun.lockb",
		"bun.lock",
	}
	found := make([]string, 0, 2)
	for _, name := range candidates {
		if fileExists(filepath.Join(absDir, name)) {
			found = append(found, name)
		}
	}
	return found
}

func chooseNodePackageManager(pkgManagerField string, lockfiles []string) (string, bool) {
	if raw := strings.TrimSpace(pkgManagerField); raw != "" {
		name := strings.ToLower(strings.SplitN(raw, "@", 2)[0])
		if name == "npm" || name == "pnpm" || name == "yarn" || name == "bun" {
			return name, len(lockfiles) > 0
		}
	}
	for _, lf := range lockfiles {
		switch lf {
		case "pnpm-lock.yaml":
			return "pnpm", true
		case "yarn.lock":
			return "yarn", true
		case "bun.lockb", "bun.lock":
			return "bun", true
		case "package-lock.json":
			return "npm", true
		}
	}
	return "npm", false
}

func nodeInstallCommand(manager string, hasLockfile bool) string {
	switch manager {
	case "pnpm":
		if hasLockfile {
			return "pnpm install --frozen-lockfile"
		}
		return "pnpm install"
	case "yarn":
		if hasLockfile {
			return "yarn install --frozen-lockfile"
		}
		return "yarn install"
	case "bun":
		if hasLockfile {
			return "bun install --frozen-lockfile"
		}
		return "bun install"
	default:
		if hasLockfile {
			return "npm ci"
		}
		return "npm install"
	}
}