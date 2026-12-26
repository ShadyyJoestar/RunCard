package adapters

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/model"
)

type CommonAdapter struct{}

func NewCommonAdapter() *CommonAdapter {
	return &CommonAdapter{}
}

func (a *CommonAdapter) ID() model.Ecosystem {
	return model.EcoCommon
}

func (a *CommonAdapter) Detect(rootDir string) (bool, error) {
	return true, nil
}

func (a *CommonAdapter) Inspect(ctx context.Context, rootDir string, cfg config.Config) (Result, error) {
	res := NewResult()

	platform := fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH)
	res.Findings = append(res.Findings, model.Finding{
		ID:        "ENV-COM-001",
		Category:  model.CatEnvironment,
		Ecosystem: model.EcoCommon,
		Severity:  model.SevInfo,
		Status:    model.StatusPass,
		Title:     fmt.Sprintf("Host platform detected: %s", platform),
		Message:   "Recorded OS and architecture for cross-machine snapshot comparisons.",
		Fix:       "No action needed.",
		Source:    "adapter",
	})

	targetEnv := strings.TrimSpace(cfg.Env.TargetFile)
	if targetEnv == "" {
		targetEnv = ".env"
	}

	envExists, envErr := checkEnvKeys(rootDir, cfg, targetEnv, &res)
	if envErr != nil {
		return res, envErr
	}

	checkGitHygiene(ctx, rootDir, targetEnv, envExists, cfg, &res)
	return res, nil
}

func checkEnvKeys(rootDir string, cfg config.Config, targetEnv string, res *Result) (bool, error) {
	exampleEnv := strings.TrimSpace(cfg.Env.ExampleFile)
	if exampleEnv == "" {
		exampleEnv = ".env.example"
	}

	exampleKeys, exampleExists, err := parseEnvKeyStatus(filepath.Join(rootDir, exampleEnv))
	if err != nil {
		return false, fmt.Errorf("read %s: %w", exampleEnv, err)
	}
	targetKeys, targetExists, err := parseEnvKeyStatus(filepath.Join(rootDir, targetEnv))
	if err != nil {
		return false, fmt.Errorf("read %s: %w", targetEnv, err)
	}

	if !exampleExists && !targetExists {
		return false, nil
	}

	for key, status := range targetKeys {
		res.EnvKeys[key] = status
	}

	if !exampleExists {
		return targetExists, nil
	}

	missingKeys := make([]string, 0)
	emptyKeys := make([]string, 0)

	for key := range exampleKeys {
		status, exists := targetKeys[key]
		if !exists {
			res.EnvKeys[key] = model.EnvMissing
			missingKeys = append(missingKeys, key)
			continue
		}
		if status == model.EnvEmpty {
			res.EnvKeys[key] = model.EnvEmpty
			emptyKeys = append(emptyKeys, key)
			continue
		}
		res.EnvKeys[key] = model.EnvPresent
	}

	slices.Sort(missingKeys)
	slices.Sort(emptyKeys)

	if len(missingKeys) > 0 {
		msg := fmt.Sprintf("Keys declared in %s are missing from %s: %s.", exampleEnv, targetEnv, strings.Join(missingKeys, ", "))
		fix := fmt.Sprintf("Copy missing keys from %s into %s and set local values.", exampleEnv, targetEnv)
		if !targetExists {
			msg = fmt.Sprintf("%s does not exist yet (%d required keys from %s are missing).", targetEnv, len(missingKeys), exampleEnv)
			fix = fmt.Sprintf("Copy %s to %s and populate local values.", exampleEnv, targetEnv)
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:        "CFG-COM-001",
			Category:  model.CatConfig,
			Ecosystem: model.EcoCommon,
			Severity:  model.SevHigh,
			Status:    model.StatusFail,
			Title:     fmt.Sprintf("Missing environment keys in %s", targetEnv),
			Message:   msg,
			Fix:       fix,
			File:      filepath.ToSlash(targetEnv),
			Source:    "adapter",
		})
	}

	if len(emptyKeys) > 0 {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "CFG-COM-001",
			Category:  model.CatConfig,
			Ecosystem: model.EcoCommon,
			Severity:  model.SevWarn,
			Status:    model.StatusWarn,
			Title:     fmt.Sprintf("Empty environment keys in %s", targetEnv),
			Message:   fmt.Sprintf("These keys are present but empty: %s.", strings.Join(emptyKeys, ", ")),
			Fix:       fmt.Sprintf("Populate values for empty keys in %s if required by your app.", targetEnv),
			File:      filepath.ToSlash(targetEnv),
			Source:    "adapter",
		})
	}

	if len(missingKeys) == 0 && len(emptyKeys) == 0 {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "CFG-COM-001",
			Category:  model.CatConfig,
			Ecosystem: model.EcoCommon,
			Severity:  model.SevInfo,
			Status:    model.StatusPass,
			Title:     fmt.Sprintf("All %d required keys from %s are present in %s", len(exampleKeys), exampleEnv, targetEnv),
			Message:   "Key-only check succeeded without exposing secret values.",
			Fix:       "No action needed.",
			File:      filepath.ToSlash(targetEnv),
			Source:    "adapter",
		})
	}

	return targetExists, nil
}

// parseEnvKeyStatus reads ONLY key names and whether values are empty or non-empty.
// Raw values are discarded immediately and never stored or returned.
func parseEnvKeyStatus(path string) (map[string]model.EnvKeyStatus, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer f.Close()

	keys := make(map[string]model.EnvKeyStatus)
	scanner := bufio.NewScanner(f)
	firstLine := true

	for scanner.Scan() {
		line := scanner.Text()
		if firstLine {
			line = strings.TrimPrefix(line, "\ufeff")
			firstLine = false
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))

		rawKey, rawVal, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(rawKey)
		if key == "" {
			continue
		}

		if isEnvValueEmpty(rawVal) {
			keys[key] = model.EnvEmpty
		} else {
			keys[key] = model.EnvPresent
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, true, err
	}
	return keys, true, nil
}

func isEnvValueEmpty(rawVal string) bool {
	v := strings.TrimSpace(rawVal)
	if v == "" || strings.HasPrefix(v, "#") {
		return true
	}
	if v[0] == '"' || v[0] == '\'' {
		quote := v[0]
		if end := strings.IndexByte(v[1:], quote); end >= 0 {
			return strings.TrimSpace(v[1:1+end]) == ""
		}
		return strings.TrimSpace(v[1:]) == ""
	}
	return false
}

func checkGitHygiene(
	ctx context.Context,
	rootDir string,
	targetEnv string,
	envExists bool,
	cfg config.Config,
	res *Result,
) {
	_, gitLookErr := exec.LookPath("git")
	gitAvailable := gitLookErr == nil

	inRepo := false
	if gitAvailable {
		inRepoOut, _, repoErr := RunCommand(ctx, rootDir, DefaultCommandTimeout, "git", "rev-parse", "--is-inside-work-tree")
		inRepo = repoErr == nil && inRepoOut == "true"
	}

	if envExists && cfg.Env.RequireGitignore {
		ignored := false
		checked := false
		sourceNote := "Matching ignore rule found in .gitignore."

		if inRepo {
			if gitIgnored, ok := checkEnvIgnoreViaGit(ctx, rootDir, targetEnv); ok {
				ignored = gitIgnored
				checked = true
				sourceNote = "Verified via 'git check-ignore'."
			}
		}

		if !checked {
			exists, fileIgnored, err := isEnvIgnoredByGitignore(filepath.Join(rootDir, ".gitignore"), targetEnv)
			if err == nil {
				ignored = exists && fileIgnored
				checked = true
			}
		}

		if checked && !ignored {
			res.Findings = append(res.Findings, model.Finding{
				ID:        "CFG-COM-002",
				Category:  model.CatConfig,
				Ecosystem: model.EcoCommon,
				Severity:  model.SevCritical,
				Status:    model.StatusFail,
				Title:     fmt.Sprintf("%s is not ignored by .gitignore", targetEnv),
				Message:   "Local environment files risk leaking secrets if staged or pushed to a repository.",
				Fix:       fmt.Sprintf("Add '%s' and '.env.*' (with '!.env.example') to .gitignore.", targetEnv),
				File:      ".gitignore",
				Source:    "adapter",
			})
		} else if checked {
			res.Findings = append(res.Findings, model.Finding{
				ID:        "CFG-COM-002",
				Category:  model.CatConfig,
				Ecosystem: model.EcoCommon,
				Severity:  model.SevInfo,
				Status:    model.StatusPass,
				Title:     fmt.Sprintf("%s is covered by .gitignore", targetEnv),
				Message:   sourceNote,
				Fix:       "No action needed.",
				File:      ".gitignore",
				Source:    "adapter",
			})
		}
	}

	if !gitAvailable {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-COM-002",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoCommon,
			Severity:  model.SevInfo,
			Status:    model.StatusSkipped,
			Title:     "Git binary not found; Git hygiene checks skipped",
			Message:   "RunCard could not locate 'git' in PATH, so tracked-secret checks were gracefully skipped.",
			Fix:       "Install Git from https://git-scm.com/downloads if you want repository hygiene checks.",
			Source:    "adapter",
		})
		return
	}

	gitVer, _, gitErr := RunCommand(ctx, rootDir, DefaultCommandTimeout, "git", "--version")
	if gitErr == nil && gitVer != "" {
		res.Runtimes["git"] = model.RuntimeInfo{
			Tool:    "git",
			Version: gitVer,
			Status:  model.StatusPass,
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-COM-002",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoCommon,
			Severity:  model.SevInfo,
			Status:    model.StatusPass,
			Title:     fmt.Sprintf("Git detected (%s)", gitVer),
			Message:   "Git binary is available for repository hygiene checks.",
			Fix:       "No action needed.",
			Source:    "adapter",
		})
	}

	if !inRepo {
		return
	}

	tracked, _, lsErr := RunCommand(ctx, rootDir, DefaultCommandTimeout, "git", "ls-files", "--", targetEnv)
	if lsErr == nil && tracked != "" {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "SEC-COM-001",
			Category:  model.CatSecret,
			Ecosystem: model.EcoCommon,
			Severity:  model.SevCritical,
			Status:    model.StatusFail,
			Title:     fmt.Sprintf("%s is tracked by Git", targetEnv),
			Message:   "Committed environment files can expose credentials in repository history.",
			Fix:       fmt.Sprintf("Run 'git rm --cached %s', add it to .gitignore, and rotate every credential inside it.", targetEnv),
			File:      filepath.ToSlash(targetEnv),
			Source:    "adapter",
		})
	}
}

func checkEnvIgnoreViaGit(ctx context.Context, rootDir, targetEnv string) (ignored bool, ok bool) {
	norm := strings.TrimPrefix(filepath.ToSlash(targetEnv), "./")
	_, _, err := RunCommand(ctx, rootDir, DefaultCommandTimeout, "git", "check-ignore", "-q", "--no-index", "--", norm)
	if err == nil {
		return true, true
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return false, true
	}
	return false, false
}

func isEnvIgnoredByGitignore(gitignorePath, targetEnv string) (bool, bool, error) {
	f, err := os.Open(gitignorePath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, false, nil
		}
		return false, false, err
	}
	defer f.Close()

	ignored := false
	scanner := bufio.NewScanner(f)
	firstLine := true

	for scanner.Scan() {
		line := scanner.Text()
		if firstLine {
			line = strings.TrimPrefix(line, "\ufeff")
			firstLine = false
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "!") {
			negPattern := strings.TrimPrefix(line, "!")
			if matchEnvIgnoreRule(negPattern, targetEnv) {
				ignored = false
			}
			continue
		}
		if matchEnvIgnoreRule(line, targetEnv) {
			ignored = true
		}
	}

	if err := scanner.Err(); err != nil {
		return true, ignored, err
	}
	return true, ignored, nil
}

func matchEnvIgnoreRule(pattern, target string) bool {
	p := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(pattern)), "/")
	t := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(target)), "/")
	if p == t {
		return true
	}
	if strings.HasPrefix(p, "**/") {
		sub := strings.TrimPrefix(p, "**/")
		if sub == t {
			return true
		}
		if !strings.Contains(sub, "/") {
			if sub == filepath.Base(t) {
				return true
			}
			if matched, err := filepath.Match(sub, filepath.Base(t)); err == nil && matched {
				return true
			}
		}
	}
	if t == ".env" && (p == ".env*" || p == "*.env") {
		return true
	}
	matched, err := filepath.Match(p, t)
	return err == nil && matched
}