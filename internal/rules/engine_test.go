package rules

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/model"
)

func TestBuiltinRulesCompileAndUnique(t *testing.T) {
	compiled, err := LoadBuiltins()
	if err != nil {
		t.Fatalf("LoadBuiltins failed: %v", err)
	}
	if len(compiled) < 30 {
		t.Fatalf("expected at least 30 built-in rules, got %d", len(compiled))
	}

	seen := make(map[string]struct{}, len(compiled))
	for _, cr := range compiled {
		if _, dup := seen[cr.Rule.ID]; dup {
			t.Fatalf("duplicate rule ID: %s", cr.Rule.ID)
		}
		seen[cr.Rule.ID] = struct{}{}
	}
}

func TestScanDetectsVulnerabilitiesAndRedactsSecrets(t *testing.T) {
	dir := t.TempDir()

	dummySecret := "FAKE_TEST_KEY_DO_NOT_LEAK_998877"
	pyContent := strings.Join([]string{
		"import subprocess, pickle, yaml",
		`API_KEY = "` + dummySecret + `"`,
		"subprocess.run(cmd, shell=True)",
		"pickle.loads(data)",
		"yaml.safe_load(raw)",
		"subprocess.run(cmd, shell=True)  # runcard-ignore: SEC-PY-001",
	}, "\n")
	writeTestFile(t, filepath.Join(dir, "app.py"), pyContent)

	jsContent := strings.Join([]string{
		"// runcard-ignore: SEC-JS-001",
		"eval(userInput);",
		"const x = eval(other);",
		"const y = <div dangerouslySetInnerHTML={{ __html: html }} />;",
		"// Avoid calling eval(x) in docs",
	}, "\n")
	writeTestFile(t, filepath.Join(dir, "index.tsx"), jsContent)

	phpContent := strings.Join([]string{
		"<?php",
		`$rows = DB::raw("SELECT * FROM users WHERE id = $id");`,
		"unserialize($payload);",
		"unserialize($safe, ['allowed_classes' => false]);",
	}, "\n")
	writeTestFile(t, filepath.Join(dir, "controller.php"), phpContent)

	// .env must never be regex-scanned
	writeTestFile(t, filepath.Join(dir, ".env"), `API_KEY="`+dummySecret+`"`)

	compiled, err := LoadEffective(config.Default(), "")
	if err != nil {
		t.Fatalf("LoadEffective failed: %v", err)
	}

	eng := NewEngine(compiled)
	res, err := eng.ScanDir(dir, ScanOptions{})
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}

	gotIDs := make([]string, 0, len(res.Findings))
	for _, f := range res.Findings {
		gotIDs = append(gotIDs, f.ID)
		if f.Source != "yaml-rule" {
			t.Errorf("expected Source=yaml-rule for %s, got %q", f.ID, f.Source)
		}
		if f.File == ".env" {
			t.Errorf("secret scanner must never scan .env directly")
		}
		if strings.Contains(f.Title, dummySecret) ||
			strings.Contains(f.Message, dummySecret) ||
			strings.Contains(f.Fix, dummySecret) ||
			strings.Contains(f.MatchMasked, dummySecret) ||
			strings.Contains(f.MatchMasked, "998877") {
			t.Fatalf("secret leaked in finding %+v", f)
		}
	}

	for _, want := range []string{"SEC-SEC-010", "SEC-PY-001", "SEC-PY-003", "SEC-JS-001", "SEC-JS-003", "SEC-PHP-006", "SEC-PHP-003"} {
		if !slices.Contains(gotIDs, want) {
			t.Errorf("expected finding %s, got %v", want, gotIDs)
		}
	}
	if slices.Contains(gotIDs, "SEC-PY-005") {
		t.Errorf("yaml.safe_load should not trigger SEC-PY-005")
	}

	jsEvalCount := 0
	pyShellCount := 0
	phpUnserializeCount := 0
	for _, id := range gotIDs {
		switch id {
		case "SEC-JS-001":
			jsEvalCount++
		case "SEC-PY-001":
			pyShellCount++
		case "SEC-PHP-003":
			phpUnserializeCount++
		}
	}
	if jsEvalCount != 1 {
		t.Errorf("expected exactly 1 SEC-JS-001 (prev-line ignore + comment skip), got %d", jsEvalCount)
	}
	if pyShellCount != 1 {
		t.Errorf("expected exactly 1 SEC-PY-001 (inline ignore), got %d", pyShellCount)
	}
	if phpUnserializeCount != 1 {
		t.Errorf("expected exactly 1 SEC-PHP-003 (exclude allowed_classes=>false), got %d", phpUnserializeCount)
	}
	if res.Stats.IgnoredMatches != 2 {
		t.Errorf("expected 2 ignored matches, got %d", res.Stats.IgnoredMatches)
	}
}

func TestDisableAndOverrideRules(t *testing.T) {
	dir := t.TempDir()
	customPath := filepath.Join(dir, "custom.yaml")
	customYAML := `version: "1.0"
rules:
  - id: SEC-JS-001
    category: security
    ecosystem: node
    severity: warn
    title: Custom eval warning override
    extensions: [".js"]
    pattern: '\beval\s*\('
    message: Overridden message.
    fix: Overridden fix.
  - id: SEC-CUSTOM-001
    category: security
    ecosystem: common
    severity: high
    pattern: 'FORBIDDEN_HELPER\s*\('
    message: Forbidden helper called.
    fix: Remove FORBIDDEN_HELPER().
`
	writeTestFile(t, customPath, customYAML)

	cfg := config.Default()
	cfg.Scanner.DisableRules = []string{"SEC-PY-001"}

	compiled, err := LoadEffective(cfg, customPath)
	if err != nil {
		t.Fatalf("LoadEffective failed: %v", err)
	}

	foundCustom := false
	for _, cr := range compiled {
		if cr.Rule.ID == "SEC-PY-001" {
			t.Fatalf("SEC-PY-001 should be disabled")
		}
		if cr.Rule.ID == "SEC-JS-001" && cr.Rule.Severity != model.SevWarn {
			t.Fatalf("expected SEC-JS-001 severity overridden to warn, got %s", cr.Rule.Severity)
		}
		if cr.Rule.ID == "SEC-CUSTOM-001" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("expected custom rule SEC-CUSTOM-001 to be loaded")
	}
}

func TestRejectInvalidRegex(t *testing.T) {
	dir := t.TempDir()
	badPath := filepath.Join(dir, "bad.yaml")
	badYAML := `version: "1.0"
rules:
  - id: SEC-BAD-001
    category: security
    ecosystem: common
    severity: high
    pattern: '(?!lookahead)foo'
    message: Bad regex.
    fix: Use valid RE2.
`
	writeTestFile(t, badPath, badYAML)

	if _, err := LoadFromPath(badPath); err == nil {
		t.Fatalf("expected invalid RE2 lookahead regex to fail")
	}
}

func TestMaskMatchURLAndAssignment(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		want      string
		forbidden []string
	}{
		{
			name:      "secret assignment with url",
			input:     `secret = "postgres://user:SuperPass@db.internal:5432/app"`,
			want:      `secret=****`,
			forbidden: []string{"SuperPass", "user"},
		},
		{
			name:      "db url assignment with query token",
			input:     `db_url = "postgres://admin:TopSecret@db.local:5432/app?token=abc999"`,
			want:      `db_url=postgres://****@db.local:5432/app?****`,
			forbidden: []string{"TopSecret", "admin", "abc999"},
		},
		{
			name:      "bare url with at-sign in password and path",
			input:     `postgres://user:p@ss@db.local:5432/@team/app?key=xyz`,
			want:      `postgres://****@db.local:5432/@team/app?****`,
			forbidden: []string{"p@ss", "user", "xyz"},
		},
		{
			name:      "json style key value",
			input:     `"api_key": "FAKE_SECRET_DO_NOT_LEAK_998877"`,
			want:      `"api_key":FAKE****`,
			forbidden: []string{"FAKE_SECRET_DO_NOT_LEAK_998877", "998877"},
		},
		{
			name:      "quoted standalone token",
			input:     `"FAKE_TEST_KEY_DO_NOT_LEAK_998877"`,
			want:      `FAKE****`,
			forbidden: []string{"FAKE_TEST_KEY_DO_NOT_LEAK_998877", "998877"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := MaskMatch(tc.input)
			if got != tc.want {
				t.Errorf("MaskMatch(%q) = %q, want %q", tc.input, got, tc.want)
			}
			for _, bad := range tc.forbidden {
				if strings.Contains(got, bad) {
					t.Errorf("MaskMatch(%q) leaked %q in %q", tc.input, bad, got)
				}
			}
		})
	}
}

func TestDisableRuleViaEnabledField(t *testing.T) {
	dir := t.TempDir()
	customPath := filepath.Join(dir, "disable.yaml")
	customYAML := `version: "1.0"
rules:
  - id: SEC-JS-001
    enabled: false
`
	writeTestFile(t, customPath, customYAML)

	compiled, err := LoadEffective(config.Default(), customPath)
	if err != nil {
		t.Fatalf("LoadEffective failed: %v", err)
	}
	for _, cr := range compiled {
		if cr.Rule.ID == "SEC-JS-001" {
			t.Fatalf("SEC-JS-001 should be disabled via enabled: false")
		}
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}