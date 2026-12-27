package adapters

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/model"
)

type PythonAdapter struct{}

func NewPythonAdapter() *PythonAdapter { return &PythonAdapter{} }

func (a *PythonAdapter) ID() model.Ecosystem { return model.EcoPython }

func (a *PythonAdapter) Detect(rootDir string) (bool, error) {
	return len(findManifestDirs(rootDir, nil, "pyproject.toml", "requirements.txt", "Pipfile")) > 0, nil
}

func (a *PythonAdapter) Inspect(ctx context.Context, rootDir string, cfg config.Config) (Result, error) {
	res := NewResult()
	dirs := findManifestDirs(rootDir, cfg.IgnorePaths, "pyproject.toml", "requirements.txt", "Pipfile")
	if len(dirs) == 0 {
		return res, nil
	}

	pyCmd, pySem, pyVer, pyFound := detectPythonRuntime(ctx, rootDir, &res)
	for _, relDir := range dirs {
		inspectPythonProject(ctx, rootDir, relDir, pyCmd, pySem, pyVer, pyFound, &res)
	}
	return res, nil
}

func detectPythonRuntime(ctx context.Context, rootDir string, res *Result) ([]string, semver, string, bool) {
	candidates := [][]string{
		{"python"},
		{"python3"},
	}
	if runtime.GOOS == "windows" {
		candidates = append(candidates, []string{"py", "-3"})
	}

	for _, cand := range candidates {
		if _, err := exec.LookPath(cand[0]); err != nil {
			continue
		}
		args := make([]string, 0, len(cand))
		args = append(args, cand[1:]...)
		args = append(args, "--version")

		stdout, stderr, err := RunCommand(ctx, rootDir, DefaultCommandTimeout, cand[0], args...)
		combined := strings.TrimSpace(stdout + " " + stderr)
		lower := strings.ToLower(combined)

		// Guard against Windows Store python.exe alias stub
		if err != nil || strings.Contains(lower, "microsoft store") || strings.Contains(lower, "was not found") {
			continue
		}
		if !strings.Contains(lower, "python") {
			continue
		}
		sv, _, verStr, ok := parseVersionParts(combined)
		if !ok {
			continue
		}

		res.Runtimes["python"] = model.RuntimeInfo{
			Tool:    "python",
			Version: verStr,
			Status:  model.StatusPass,
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-PY-001",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoPython,
			Severity:  model.SevInfo,
			Status:    model.StatusPass,
			Title:     fmt.Sprintf("Python %s detected (%s)", verStr, strings.Join(cand, " ")),
			Message:   "Active Python interpreter is usable.",
			Fix:       "No action needed.",
			Source:    "adapter",
		})
		return cand, sv, verStr, true
	}

	res.Runtimes["python"] = model.RuntimeInfo{
		Tool:    "python",
		Version: "not found",
		Status:  model.StatusFail,
	}
	res.Findings = append(res.Findings, model.Finding{
		ID:        "ENV-PY-001",
		Category:  model.CatEnvironment,
		Ecosystem: model.EcoPython,
		Severity:  model.SevHigh,
		Status:    model.StatusFail,
		Title:     "Python 3 runtime not found",
		Message:   "Python manifest was detected, but no working python/python3 interpreter was found (Windows Store stubs are ignored).",
		Fix:       "Install Python 3 from https://www.python.org (check 'Add python.exe to PATH') or use uv/pyenv.",
		Source:    "adapter",
	})
	return nil, semver{}, "", false
}

func inspectPythonProject(
	ctx context.Context,
	rootDir string,
	relDir string,
	pyCmd []string,
	pySem semver,
	pyVer string,
	pyFound bool,
	res *Result,
) {
	absDir := filepath.Join(rootDir, filepath.FromSlash(relDir))
	pyprojectPath := filepath.Join(absDir, "pyproject.toml")

	if fileExists(pyprojectPath) && pyFound {
		if req := parseRequiresPython(pyprojectPath); req != "" {
			info := res.Runtimes["python"]
			if info.Required == "" {
				info.Required = req
			}
			ok, supported := checkVersionConstraint(pySem, req)
			pyFile := relFile(relDir, "pyproject.toml")
			if !supported {
				res.Findings = append(res.Findings, model.Finding{
					ID:        "ENV-PY-002",
					Category:  model.CatEnvironment,
					Ecosystem: model.EcoPython,
					Severity:  model.SevInfo,
					Status:    model.StatusSkipped,
					Title:     fmt.Sprintf("Skipped unsupported requires-python '%s'", req),
					Message:   fmt.Sprintf("Constraint in %s could not be evaluated automatically.", pyFile),
					Fix:       "Verify Python version manually against requires-python.",
					File:      pyFile,
					Source:    "adapter",
				})
			} else if !ok {
				info.Status = model.StatusFail
				res.Findings = append(res.Findings, model.Finding{
					ID:        "ENV-PY-002",
					Category:  model.CatEnvironment,
					Ecosystem: model.EcoPython,
					Severity:  model.SevHigh,
					Status:    model.StatusFail,
					Title:     fmt.Sprintf("Python version mismatch: %s (requires %s)", pyVer, req),
					Message:   fmt.Sprintf("%s requires Python '%s', but local interpreter is %s.", pyFile, req, pyVer),
					Fix:       "Install a matching Python version and recreate your virtual environment.",
					File:      pyFile,
					Source:    "adapter",
				})
			} else {
				res.Findings = append(res.Findings, model.Finding{
					ID:        "ENV-PY-002",
					Category:  model.CatEnvironment,
					Ecosystem: model.EcoPython,
					Severity:  model.SevInfo,
					Status:    model.StatusPass,
					Title:     fmt.Sprintf("Python %s satisfies requires-python (%s)", pyVer, req),
					Message:   fmt.Sprintf("Constraint declared in %s is met.", pyFile),
					Fix:       "No action needed.",
					File:      pyFile,
					Source:    "adapter",
				})
			}
			res.Runtimes["python"] = info
		}
	}

	venvActive := os.Getenv("VIRTUAL_ENV") != "" || os.Getenv("CONDA_PREFIX") != ""
	hasDotVenv := dirExists(filepath.Join(absDir, ".venv"))
	hasVenv := dirExists(filepath.Join(absDir, "venv"))
	if venvActive {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-PY-003",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoPython,
			Severity:  model.SevInfo,
			Status:    model.StatusPass,
			Title:     "Python virtual environment is active",
			Message:   "Isolated environment detected via VIRTUAL_ENV/CONDA_PREFIX.",
			Fix:       "No action needed.",
			Source:    "adapter",
		})
	} else {
		activateHint := "source .venv/bin/activate"
		if runtime.GOOS == "windows" {
			activateHint = `.venv\Scripts\Activate.ps1`
		}
		fix := fmt.Sprintf("Create and activate a venv: '%s' then activate with '%s'.", cdPrefix(relDir, "python -m venv .venv"), activateHint)
		if hasDotVenv {
			fix = fmt.Sprintf("Activate the existing .venv using '%s'.", cdPrefix(relDir, activateHint))
		} else if hasVenv {
			venvHint := "source venv/bin/activate"
			if runtime.GOOS == "windows" {
				venvHint = `venv\Scripts\Activate.ps1`
			}
			fix = fmt.Sprintf("Activate the existing venv using '%s'.", cdPrefix(relDir, venvHint))
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-PY-003",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoPython,
			Severity:  model.SevWarn,
			Status:    model.StatusWarn,
			Title:     "No active Python virtual environment detected",
			Message:   "Using global Python risks dependency conflicts across projects.",
			Fix:       fix,
			Source:    "adapter",
		})
	}

	checkPythonManager(ctx, rootDir, absDir, relDir, pyCmd, pyFound, res)
	checkPythonGitignore(rootDir, absDir, relDir, hasDotVenv, hasVenv, res)
}

func checkPythonManager(
	ctx context.Context,
	rootDir string,
	absDir string,
	relDir string,
	pyCmd []string,
	pyFound bool,
	res *Result,
) {
	manager := "pip"
	installHint := "pip install -r requirements.txt"
	pyprojectBytes, _ := os.ReadFile(filepath.Join(absDir, "pyproject.toml"))
	pyprojectText := string(pyprojectBytes)

	switch {
	case fileExists(filepath.Join(absDir, "uv.lock")):
		manager = "uv"
		installHint = "uv sync"
	case fileExists(filepath.Join(absDir, "poetry.lock")) || strings.Contains(pyprojectText, "[tool.poetry]"):
		manager = "poetry"
		installHint = "poetry install"
	case fileExists(filepath.Join(absDir, "Pipfile")):
		manager = "pipenv"
		installHint = "pipenv install"
	case len(pyprojectBytes) > 0 && !fileExists(filepath.Join(absDir, "requirements.txt")):
		installHint = "pip install -e ."
	}

	available := false
	if manager == "pip" {
		if _, err := exec.LookPath("pip"); err == nil {
			available = true
		} else if _, err := exec.LookPath("pip3"); err == nil {
			available = true
		} else if pyFound {
			args := make([]string, 0, len(pyCmd)+2)
			args = append(args, pyCmd[1:]...)
			args = append(args, "-m", "pip", "--version")
			if _, _, err := RunCommand(ctx, rootDir, DefaultCommandTimeout, pyCmd[0], args...); err == nil {
				available = true
			}
		}
	} else {
		_, err := exec.LookPath(manager)
		available = err == nil
	}

	if available {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "DEP-PY-001",
			Category:  model.CatDependency,
			Ecosystem: model.EcoPython,
			Severity:  model.SevInfo,
			Status:    model.StatusPass,
			Title:     fmt.Sprintf("Python package manager '%s' available", manager),
			Message:   fmt.Sprintf("Install dependencies when needed with '%s'.", cdPrefix(relDir, installHint)),
			Fix:       "No action needed.",
			Source:    "adapter",
		})
		return
	}

	res.Findings = append(res.Findings, model.Finding{
		ID:        "DEP-PY-001",
		Category:  model.CatDependency,
		Ecosystem: model.EcoPython,
		Severity:  model.SevWarn,
		Status:    model.StatusWarn,
		Title:     fmt.Sprintf("Python package manager '%s' not found", manager),
		Message:   fmt.Sprintf("This project expects '%s' to manage dependencies.", manager),
		Fix:       fmt.Sprintf("Install '%s' and run '%s'.", manager, cdPrefix(relDir, installHint)),
		Source:    "adapter",
	})
}

func checkPythonGitignore(rootDir, absDir, relDir string, hasDotVenv, hasVenv bool, res *Result) {
	gitignorePath := filepath.Join(absDir, ".gitignore")
	fileLabel := relFile(relDir, ".gitignore")
	if !fileExists(gitignorePath) {
		rootIgnore := filepath.Join(rootDir, ".gitignore")
		if rootIgnore != gitignorePath && fileExists(rootIgnore) {
			gitignorePath = rootIgnore
			fileLabel = ".gitignore"
		}
	}

	raw, err := os.ReadFile(gitignorePath)
	if err != nil {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "CFG-PY-001",
			Category:  model.CatConfig,
			Ecosystem: model.EcoPython,
			Severity:  model.SevWarn,
			Status:    model.StatusWarn,
			Title:     "Missing .gitignore for Python artifacts",
			Message:   "Without .gitignore, .venv/ and __pycache__/ can accidentally bloat commits.",
			Fix:       "Create .gitignore containing .venv/, venv/, and __pycache__/.",
			File:      fileLabel,
			Source:    "adapter",
		})
		return
	}

	content := strings.ToLower(string(raw))
	hasPycacheIgnore := strings.Contains(content, "__pycache__")
	hasVenvIgnore := strings.Contains(content, ".venv") || (hasVenv && !hasDotVenv && strings.Contains(content, "venv"))

	missing := make([]string, 0, 2)
	if !hasVenvIgnore {
		missing = append(missing, ".venv/")
	}
	if !hasPycacheIgnore {
		missing = append(missing, "__pycache__/")
	}
	if len(missing) > 0 {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "CFG-PY-001",
			Category:  model.CatConfig,
			Ecosystem: model.EcoPython,
			Severity:  model.SevWarn,
			Status:    model.StatusWarn,
			Title:     fmt.Sprintf("Python ignore rules missing in %s: %s", fileLabel, strings.Join(missing, ", ")),
			Message:   "Virtual environments and bytecode cache directories should not be committed to Git.",
			Fix:       fmt.Sprintf("Add %s to %s.", strings.Join(missing, ", "), fileLabel),
			File:      fileLabel,
			Source:    "adapter",
		})
	}
}

func parseRequiresPython(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "requires-python" {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) >= 2 && (val[0] == '"' || val[0] == '\'') {
			quote := val[0]
			if end := strings.IndexByte(val[1:], quote); end >= 0 {
				return strings.TrimSpace(val[1 : 1+end])
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return ""
	}
	return ""
}