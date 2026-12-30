package adapters

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/model"
)

type PHPAdapter struct{}

type composerJSON struct {
	Name    string            `json:"name"`
	Require map[string]string `json:"require"`
}

func NewPHPAdapter() *PHPAdapter {
	return &PHPAdapter{}
}

func (a *PHPAdapter) ID() model.Ecosystem {
	return model.EcoPHP
}

func (a *PHPAdapter) Detect(rootDir string) (bool, error) {
	return len(findManifestDirs(rootDir, nil, "composer.json", "artisan")) > 0, nil
}

func (a *PHPAdapter) Inspect(ctx context.Context, rootDir string, cfg config.Config) (Result, error) {
	res := NewResult()
	dirs := findManifestDirs(rootDir, cfg.IgnorePaths, "composer.json", "artisan")
	if len(dirs) == 0 {
		return res, nil
	}

	phpSem, phpVer, phpFound := detectPHPRuntime(ctx, rootDir, &res)
	loadedSet := make(map[string]struct{})
	if phpFound {
		exts := detectPHPExtensions(ctx, rootDir)
		if len(exts) > 0 {
			res.Extensions["php"] = exts
			for _, ext := range exts {
				loadedSet[normalizeExtName(ext)] = struct{}{}
			}
		}
	}

	detectComposerBinary(ctx, rootDir, &res)

	for _, relDir := range dirs {
		inspectPHPProject(rootDir, relDir, cfg, phpSem, phpVer, phpFound, loadedSet, &res)
	}
	return res, nil
}

func detectPHPRuntime(ctx context.Context, rootDir string, res *Result) (semver, string, bool) {
	if _, err := exec.LookPath("php"); err != nil {
		res.Runtimes["php"] = model.RuntimeInfo{
			Tool:    "php",
			Version: "not found",
			Status:  model.StatusFail,
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-PHP-001",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoPHP,
			Severity:  model.SevHigh,
			Status:    model.StatusFail,
			Title:     "PHP runtime not found",
			Message:   "composer.json or artisan was detected, but 'php' is not available in PATH.",
			Fix:       "Install PHP 8.2+ (or add your Laragon/XAMPP/Herd PHP folder to PATH).",
			Source:    "adapter",
		})
		return semver{}, "", false
	}

	out, _, err := RunCommand(ctx, rootDir, DefaultCommandTimeout, "php", "-v")
	if err != nil {
		res.Runtimes["php"] = model.RuntimeInfo{
			Tool:    "php",
			Version: "error",
			Status:  model.StatusFail,
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-PHP-001",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoPHP,
			Severity:  model.SevHigh,
			Status:    model.StatusFail,
			Title:     "Failed to execute 'php -v'",
			Message:   fmt.Sprintf("PHP binary exists but version check failed: %v", err),
			Fix:       "Check your PHP installation and php.ini configuration.",
			Source:    "adapter",
		})
		return semver{}, "", false
	}

	sv, _, verStr, ok := parseVersionParts(extractPHPBanner(out))
	if !ok {
		res.Runtimes["php"] = model.RuntimeInfo{
			Tool:    "php",
			Version: out,
			Status:  model.StatusFail,
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-PHP-001",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoPHP,
			Severity:  model.SevHigh,
			Status:    model.StatusFail,
			Title:     "Could not parse PHP version",
			Message:   fmt.Sprintf("Unexpected output from 'php -v': %s", out),
			Fix:       "Verify 'php -v' returns a standard PHP CLI version banner.",
			Source:    "adapter",
		})
		return semver{}, "", false
	}

	res.Runtimes["php"] = model.RuntimeInfo{
		Tool:    "php",
		Version: verStr,
		Status:  model.StatusPass,
	}
	res.Findings = append(res.Findings, model.Finding{
		ID:        "ENV-PHP-001",
		Category:  model.CatEnvironment,
		Ecosystem: model.EcoPHP,
		Severity:  model.SevInfo,
		Status:    model.StatusPass,
		Title:     fmt.Sprintf("PHP %s detected", verStr),
		Message:   "PHP CLI runtime is installed and responsive.",
		Fix:       "No action needed.",
		Source:    "adapter",
	})
	return sv, verStr, true
}

func extractPHPBanner(out string) string {
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "PHP ") {
			return trimmed
		}
	}
	return out
}

func detectPHPExtensions(ctx context.Context, rootDir string) []string {
	out, _, err := RunCommand(ctx, rootDir, DefaultCommandTimeout, "php", "-m")
	if err != nil || out == "" {
		return nil
	}

	seen := make(map[string]struct{})
	for _, line := range strings.Split(out, "\n") {
		name := strings.ToLower(strings.TrimSpace(line))
		if name == "" || strings.HasPrefix(name, "[") {
			continue
		}
		seen[name] = struct{}{}
	}

	exts := make([]string, 0, len(seen))
	for ext := range seen {
		exts = append(exts, ext)
	}
	slices.Sort(exts)
	return exts
}

func detectComposerBinary(ctx context.Context, rootDir string, res *Result) {
	if _, err := exec.LookPath("composer"); err != nil {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-PHP-003",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoPHP,
			Severity:  model.SevWarn,
			Status:    model.StatusWarn,
			Title:     "Composer binary not found",
			Message:   "Composer is needed to install and verify PHP dependencies.",
			Fix:       "Install Composer from https://getcomposer.org/download/ and ensure it is in PATH.",
			Source:    "adapter",
		})
		return
	}

	out, _, err := RunCommand(ctx, rootDir, DefaultCommandTimeout, "composer", "--version")
	if err != nil {
		res.Runtimes["composer"] = model.RuntimeInfo{
			Tool:    "composer",
			Version: "error",
			Status:  model.StatusWarn,
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-PHP-003",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoPHP,
			Severity:  model.SevWarn,
			Status:    model.StatusWarn,
			Title:     "Failed to execute 'composer --version'",
			Message:   fmt.Sprintf("Composer binary exists in PATH, but version check failed: %v", err),
			Fix:       "Verify Composer works manually by running 'composer --version' in your terminal.",
			Source:    "adapter",
		})
		return
	}

	_, _, verStr, ok := parseVersionParts(out)
	if !ok {
		res.Runtimes["composer"] = model.RuntimeInfo{
			Tool:    "composer",
			Version: "unparsed",
			Status:  model.StatusWarn,
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:        "ENV-PHP-003",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoPHP,
			Severity:  model.SevWarn,
			Status:    model.StatusWarn,
			Title:     "Could not parse Composer version",
			Message:   "Composer exists in PATH, but its version output did not match a supported version format.",
			Fix:       "Run 'composer --version' manually and verify that the installed Composer CLI is working.",
			Source:    "adapter",
		})
		return
	}

	res.Runtimes["composer"] = model.RuntimeInfo{
		Tool:    "composer",
		Version: verStr,
		Status:  model.StatusPass,
	}
	res.Findings = append(res.Findings, model.Finding{
		ID:        "ENV-PHP-003",
		Category:  model.CatEnvironment,
		Ecosystem: model.EcoPHP,
		Severity:  model.SevInfo,
		Status:    model.StatusPass,
		Title:     fmt.Sprintf("Composer %s detected", verStr),
		Message:   "Composer CLI is available and its version was parsed successfully.",
		Fix:       "No action needed.",
		Source:    "adapter",
	})
}

func inspectPHPProject(
	rootDir string,
	relDir string,
	cfg config.Config,
	phpSem semver,
	phpVer string,
	phpFound bool,
	loadedSet map[string]struct{},
	res *Result,
) {
	absDir := filepath.Join(rootDir, filepath.FromSlash(relDir))
	composerPath := filepath.Join(absDir, "composer.json")

	if fileExists(composerPath) {
		manifestFile := relFile(relDir, "composer.json")
		raw, err := os.ReadFile(composerPath)
		if err != nil {
			res.Findings = append(res.Findings, model.Finding{
				ID:        "CFG-PHP-000",
				Category:  model.CatConfig,
				Ecosystem: model.EcoPHP,
				Severity:  model.SevWarn,
				Status:    model.StatusWarn,
				Title:     "Could not read composer.json",
				Message:   fmt.Sprintf("Failed to read %s: %v", manifestFile, err),
				Fix:       "Check file permissions for composer.json.",
				File:      manifestFile,
				Source:    "adapter",
			})
		} else {
			var comp composerJSON
			if err := json.Unmarshal(raw, &comp); err != nil {
				res.Findings = append(res.Findings, model.Finding{
					ID:        "CFG-PHP-000",
					Category:  model.CatConfig,
					Ecosystem: model.EcoPHP,
					Severity:  model.SevWarn,
					Status:    model.StatusWarn,
					Title:     "Invalid JSON in composer.json",
					Message:   fmt.Sprintf("Could not parse %s: %v", manifestFile, err),
					Fix:       "Fix JSON syntax errors in composer.json and re-run check.",
					File:      manifestFile,
					Source:    "adapter",
				})
			} else {
				if req := strings.TrimSpace(comp.Require["php"]); req != "" && phpFound {
					info := res.Runtimes["php"]
					if info.Required == "" {
						info.Required = req
					}
					ok, supported := checkVersionConstraint(phpSem, req)
					if !supported {
						res.Findings = append(res.Findings, model.Finding{
							ID:        "ENV-PHP-001",
							Category:  model.CatEnvironment,
							Ecosystem: model.EcoPHP,
							Severity:  model.SevInfo,
							Status:    model.StatusSkipped,
							Title:     fmt.Sprintf("Skipped unsupported PHP constraint '%s'", req),
							Message:   fmt.Sprintf("Constraint in %s could not be evaluated automatically.", manifestFile),
							Fix:       "Verify PHP version manually against composer.json require.php.",
							File:      manifestFile,
							Source:    "adapter",
						})
					} else if !ok {
						info.Status = model.StatusFail
						res.Findings = append(res.Findings, model.Finding{
							ID:        "ENV-PHP-001",
							Category:  model.CatEnvironment,
							Ecosystem: model.EcoPHP,
							Severity:  model.SevHigh,
							Status:    model.StatusFail,
							Title:     fmt.Sprintf("PHP version mismatch: %s (requires %s)", phpVer, req),
							Message:   fmt.Sprintf("%s requires PHP '%s', but active CLI is PHP %s.", manifestFile, req, phpVer),
							Fix:       "Upgrade or switch the active PHP version in PATH to satisfy composer.json.",
							File:      manifestFile,
							Source:    "adapter",
						})
					} else {
						res.Findings = append(res.Findings, model.Finding{
							ID:        "ENV-PHP-001",
							Category:  model.CatEnvironment,
							Ecosystem: model.EcoPHP,
							Severity:  model.SevInfo,
							Status:    model.StatusPass,
							Title:     fmt.Sprintf("PHP %s satisfies require.php (%s)", phpVer, req),
							Message:   fmt.Sprintf("Constraint declared in %s is met.", manifestFile),
							Fix:       "No action needed.",
							File:      manifestFile,
							Source:    "adapter",
						})
					}
					res.Runtimes["php"] = info
				}

				if phpFound {
					reqKeys := make([]string, 0, len(comp.Require))
					for k := range comp.Require {
						if strings.HasPrefix(strings.ToLower(k), "ext-") {
							reqKeys = append(reqKeys, k)
						}
					}
					slices.Sort(reqKeys)

					missingCount := 0
					for _, key := range reqKeys {
						extName := strings.TrimPrefix(strings.ToLower(key), "ext-")
						if _, ok := loadedSet[normalizeExtName(extName)]; !ok {
							missingCount++
							res.Findings = append(res.Findings, model.Finding{
								ID:        "ENV-PHP-002",
								Category:  model.CatEnvironment,
								Ecosystem: model.EcoPHP,
								Severity:  model.SevHigh,
								Status:    model.StatusFail,
								Title:     fmt.Sprintf("Missing required PHP extension: %s", extName),
								Message:   fmt.Sprintf("%s requires %s, but it is not loaded in active php.ini.", manifestFile, key),
								Fix:       fmt.Sprintf("Enable 'extension=%s' in php.ini (run 'php --ini' to locate it) and re-check.", extName),
								File:      manifestFile,
								Source:    "adapter",
							})
						}
					}
					if len(reqKeys) > 0 && missingCount == 0 {
						res.Findings = append(res.Findings, model.Finding{
							ID:        "ENV-PHP-002",
							Category:  model.CatEnvironment,
							Ecosystem: model.EcoPHP,
							Severity:  model.SevInfo,
							Status:    model.StatusPass,
							Title:     fmt.Sprintf("All %d required PHP extensions are loaded", len(reqKeys)),
							Message:   fmt.Sprintf("Extensions declared in %s match 'php -m'.", manifestFile),
							Fix:       "No action needed.",
							File:      manifestFile,
							Source:    "adapter",
						})
					}
				}
			}
		}

		if !fileExists(filepath.Join(absDir, "vendor", "autoload.php")) {
			res.Findings = append(res.Findings, model.Finding{
				ID:        "DEP-PHP-001",
				Category:  model.CatDependency,
				Ecosystem: model.EcoPHP,
				Severity:  model.SevHigh,
				Status:    model.StatusFail,
				Title:     fmt.Sprintf("Missing vendor/autoload.php for %s", manifestFile),
				Message:   "Composer dependencies have not been installed locally.",
				Fix:       fmt.Sprintf("Run '%s'.", cdPrefix(relDir, "composer install")),
				File:      relFile(relDir, "vendor/autoload.php"),
				Source:    "adapter",
			})
		} else {
			res.Findings = append(res.Findings, model.Finding{
				ID:        "DEP-PHP-001",
				Category:  model.CatDependency,
				Ecosystem: model.EcoPHP,
				Severity:  model.SevInfo,
				Status:    model.StatusPass,
				Title:     fmt.Sprintf("Composer vendor directory ready for %s", manifestFile),
				Message:   "vendor/autoload.php exists.",
				Fix:       "No action needed.",
				File:      relFile(relDir, "vendor/autoload.php"),
				Source:    "adapter",
			})
		}
	}

	if fileExists(filepath.Join(absDir, "artisan")) {
		checkLaravelHygiene(absDir, relDir, cfg, res)
	}
}

func checkLaravelHygiene(absDir, relDir string, cfg config.Config, res *Result) {
	targetEnv := strings.TrimSpace(cfg.Env.TargetFile)
	if targetEnv == "" {
		targetEnv = ".env"
	}
	envPath := filepath.Join(absDir, targetEnv)
	if !fileExists(envPath) {
		return
	}

	envLabel := relFile(relDir, targetEnv)
	hasAppKey, appKeyEmpty, appDebugTrue := inspectLaravelEnv(envPath)

	if !hasAppKey || appKeyEmpty {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "CFG-PHP-001",
			Category:  model.CatConfig,
			Ecosystem: model.EcoPHP,
			Severity:  model.SevHigh,
			Status:    model.StatusFail,
			Title:     "Laravel APP_KEY is missing or empty",
			Message:   fmt.Sprintf("Detected Laravel artisan project, but APP_KEY is unset in %s.", envLabel),
			Fix:       fmt.Sprintf("Run '%s'.", cdPrefix(relDir, "php artisan key:generate")),
			File:      envLabel,
			Source:    "adapter",
		})
	}
	if appDebugTrue {
		res.Findings = append(res.Findings, model.Finding{
			ID:        "CFG-PHP-001",
			Category:  model.CatConfig,
			Ecosystem: model.EcoPHP,
			Severity:  model.SevWarn,
			Status:    model.StatusWarn,
			Title:     "Laravel APP_DEBUG is set to true",
			Message:   fmt.Sprintf("Debug mode in %s can leak stack traces and environment details if exposed publicly.", envLabel),
			Fix:       "Set APP_DEBUG=false before public demos or deployment.",
			File:      envLabel,
			Source:    "adapter",
		})
	}
}

// inspectLaravelEnv checks APP_KEY presence/emptiness and APP_DEBUG boolean state
// without ever returning or storing raw secret values.
func inspectLaravelEnv(path string) (hasAppKey, appKeyEmpty, appDebugTrue bool) {
	f, err := os.Open(path)
	if err != nil {
		return false, false, false
	}
	defer f.Close()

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
		val := parseEnvValue(rawVal)

		switch key {
		case "APP_KEY":
			hasAppKey = true
			appKeyEmpty = strings.TrimSpace(val) == ""
		case "APP_DEBUG":
			norm := strings.ToLower(strings.TrimSpace(val))
			appDebugTrue = norm == "true" || norm == "1"
		}
	}
	if err := scanner.Err(); err != nil {
		// Preserve flags parsed before any read/token error to avoid false positives.
		return hasAppKey, appKeyEmpty, appDebugTrue
	}
	return hasAppKey, appKeyEmpty, appDebugTrue
}

func parseEnvValue(rawVal string) string {
	v := strings.TrimSpace(rawVal)
	if v == "" || strings.HasPrefix(v, "#") {
		return ""
	}
	if v[0] == '"' || v[0] == '\'' {
		quote := v[0]
		if end := strings.IndexByte(v[1:], quote); end >= 0 {
			return v[1 : 1+end]
		}
		return v[1:]
	}
	for i := 0; i < len(v); i++ {
		if v[i] == '#' && i > 0 && (v[i-1] == ' ' || v[i-1] == '\t') {
			return strings.TrimSpace(v[:i])
		}
	}
	return v
}

func normalizeExtName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.ReplaceAll(n, "_", "-")
	n = strings.ReplaceAll(n, " ", "-")
	return n
}
