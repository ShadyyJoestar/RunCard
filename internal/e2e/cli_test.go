package e2e

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to locate current test file")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func buildBinary(t *testing.T, root string) string {
	t.Helper()
	name := "runcard-e2e"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-o", binPath, ".")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}
	return binPath
}

func runCLI(t *testing.T, bin, workDir string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir = workDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("failed to execute %v: %v", args, err)
		}
	}
	return stdout.String(), stderr.String(), exitCode
}

func TestCLIEndToEndSmoke(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping E2E binary smoke test in -short mode")
	}

	root := repoRoot(t)
	bin := buildBinary(t, root)

	t.Run("init_and_refuse_overwrite", func(t *testing.T) {
		dir := t.TempDir()
		_, stderr, code := runCLI(t, bin, root, "init", "--dir", dir)
		if code != 0 {
			t.Fatalf("expected exit 0 from init, got %d (stderr: %s)", code, stderr)
		}
		if _, err := os.Stat(filepath.Join(dir, ".runcard.yml")); err != nil {
			t.Fatalf(".runcard.yml was not created: %v", err)
		}
		_, _, code2 := runCLI(t, bin, root, "init", "--dir", dir)
		if code2 != 2 {
			t.Fatalf("expected exit 2 on duplicate init without --force, got %d", code2)
		}
	})

	t.Run("invalid_only_flag_returns_exit_2", func(t *testing.T) {
		_, _, code := runCLI(t, bin, root, "check", "--dir", root, "--only", "unknown-eco")
		if code != 2 {
			t.Fatalf("expected exit 2 for invalid --only, got %d", code)
		}
	})

	t.Run("scan_insecure_go_ast_fixture", func(t *testing.T) {
		fixtureDir := filepath.Join(root, "testdata", "fixtures", "insecure-go")
		stdout, stderr, code := runCLI(t, bin, root, "scan", "--dir", fixtureDir, "--format", "json")
		if code != 1 {
			t.Fatalf("expected exit 1 on insecure-go fixture, got %d (stderr: %s)", code, stderr)
		}

		var payload struct {
			Findings []struct {
				ID     string `json:"id"`
				Source string `json:"source"`
			} `json:"findings"`
		}
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
			t.Fatalf("invalid JSON from scan: %v\n%s", err, stdout)
		}

		counts := make(map[string]int)
		for _, f := range payload.Findings {
			if f.Source == "ast" {
				counts[f.ID]++
			}
		}
		for _, id := range []string{"SEC-GO-001", "SEC-GO-002", "SEC-GO-003", "SEC-GO-004", "SEC-GO-005"} {
			if counts[id] != 1 {
				t.Errorf("expected 1 AST finding for %s, got %d", id, counts[id])
			}
		}
	})

	t.Run("zero_secret_leak_terminal_json_html", func(t *testing.T) {
		dir := t.TempDir()
		rawCodeSecret := "z9Q2mK7x" + "P4vN8wR1" + "tY6bC3fH5jL0sD"
		rawEnvSecret := "ENV_ONLY_SECRET_" + "9876543210ABCDEF"

		if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte(`const signing_key = "`+rawCodeSecret+"\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("API_KEY="+rawEnvSecret+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		termOut, stderr, code := runCLI(t, bin, root, "scan", "--dir", dir, "--strict", "--no-color")
		if code != 1 {
			t.Fatalf("expected exit 1 with --strict on secret finding, got %d (stderr: %s)", code, stderr)
		}
		if strings.Contains(termOut, rawCodeSecret) || strings.Contains(termOut, rawEnvSecret) {
			t.Fatalf("raw secret leaked in terminal output")
		}

		jsonOut, _, _ := runCLI(t, bin, root, "scan", "--dir", dir, "--format", "json")
		if strings.Contains(jsonOut, rawCodeSecret) || strings.Contains(jsonOut, rawEnvSecret) {
			t.Fatalf("raw secret leaked in JSON output")
		}
		if strings.Contains(jsonOut, `".env"`) {
			t.Fatalf(".env must never be scanned or reported as a file finding")
		}

		htmlPath := filepath.Join(t.TempDir(), "scan.html")
		_, stderr, htmlCode := runCLI(t, bin, root, "scan", "--dir", dir, "--strict", "--format", "html", "--out", htmlPath)
		if htmlCode != 1 {
			t.Fatalf("expected exit 1 with --strict for HTML scan, got %d (stderr: %s)", htmlCode, stderr)
		}
		htmlBytes, err := os.ReadFile(htmlPath)
		if err != nil {
			t.Fatalf("HTML report not written: %v", err)
		}
		htmlStr := string(htmlBytes)
		if !strings.Contains(htmlStr, "<!DOCTYPE html>") {
			t.Fatalf("HTML report missing DOCTYPE")
		}
		if strings.Contains(htmlStr, rawCodeSecret) || strings.Contains(htmlStr, rawEnvSecret) {
			t.Fatalf("raw secret leaked in HTML output")
		}
		if strings.Contains(htmlStr, "<script src=") || strings.Contains(htmlStr, "<link ") {
			t.Fatalf("HTML report contains external asset tags")
		}
	})

	t.Run("doctor_broken_node_html", func(t *testing.T) {
		fixtureDir := filepath.Join(root, "testdata", "fixtures", "broken-node")
		htmlPath := filepath.Join(t.TempDir(), "doctor.html")
		_, stderr, code := runCLI(t, bin, root, "doctor", "--dir", fixtureDir, "--format", "html", "--out", htmlPath)
		if code != 1 {
			t.Fatalf("expected exit 1 on broken-node fixture, got %d (stderr: %s)", code, stderr)
		}
		data, err := os.ReadFile(htmlPath)
		if err != nil {
			t.Fatalf("doctor HTML report missing: %v", err)
		}
		out := string(data)
		for _, want := range []string{"<!DOCTYPE html>", "broken-node-fixture", "Exit Code: 1"} {
			if !strings.Contains(out, want) {
				t.Errorf("expected %q in doctor HTML report", want)
			}
		}
	})

	t.Run("snap_and_diff_html_plus_missing_file_exit_2", func(t *testing.T) {
		snapOut := filepath.Join(t.TempDir(), "self.json")
		_, stderr, code := runCLI(t, bin, root, "snap", "--dir", root, "--label", "ci-smoke", "--out", snapOut)
		if code != 0 {
			t.Fatalf("expected exit 0 from snap, got %d (stderr: %s)", code, stderr)
		}

		_, _, sameCode := runCLI(t, bin, root, "diff", snapOut, snapOut)
		if sameCode != 0 {
			t.Fatalf("expected exit 0 when diffing snapshot against itself, got %d", sameCode)
		}

		snapA := filepath.Join(root, "testdata", "snapshots", "laptop-a.json")
		snapB := filepath.Join(root, "testdata", "snapshots", "laptop-b.json")

		_, _, nonStrictCode := runCLI(t, bin, root, "diff", snapA, snapB)
		if nonStrictCode != 0 {
			t.Fatalf("expected exit 0 on diff without --strict, got %d", nonStrictCode)
		}

		diffHTML := filepath.Join(t.TempDir(), "diff.html")
		_, stderr, diffCode := runCLI(t, bin, root, "diff", snapA, snapB, "--strict", "--format", "html", "--out", diffHTML)
		if diffCode != 1 {
			t.Fatalf("expected exit 1 on laptop-a vs laptop-b drift with --strict, got %d (stderr: %s)", diffCode, stderr)
		}
		data, err := os.ReadFile(diffHTML)
		if err != nil {
			t.Fatalf("diff HTML report missing: %v", err)
		}
		out := string(data)
		for _, want := range []string{"laptop-a", "laptop-b", "pdo_mysql", "APP_KEY", "DB_PASSWORD", "signing_key=z9Q2****"} {
			if !strings.Contains(out, want) {
				t.Errorf("expected %q in diff HTML report", want)
			}
		}

		_, _, missingCode := runCLI(t, bin, root, "diff", filepath.Join(t.TempDir(), "nope.json"), snapA)
		if missingCode != 2 {
			t.Fatalf("expected exit 2 on missing baseline snapshot, got %d", missingCode)
		}
	})
}