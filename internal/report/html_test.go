package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ShadyyJoestar/RunCard/internal/model"
)

func TestRenderHTMLEscapesXSSAndIsOfflineSelfContained(t *testing.T) {
	xss := `<script>alert("xss")</script>`
	var buf bytes.Buffer

	err := RenderHTML(&buf, HTMLInput{
		Title:       "Doctor Report " + xss,
		ProjectName: "demo-" + xss,
		Ecosystems:  []model.Ecosystem{model.EcoNode, model.EcoPHP},
		Host:        "windows/amd64",
		ToolVersion: "v1.0.0-test",
		GeneratedAt: "2026-12-28T00:00:00Z",
		ExitCode:    1,
		Runtimes: map[string]model.RuntimeInfo{
			"node": {Tool: "node", Version: "24.22.1", Required: ">=20.0.0", Status: model.StatusPass},
		},
		Extensions: map[string][]string{
			"php": {"mbstring", "pdo_mysql"},
		},
		EnvKeys: map[string]model.EnvKeyStatus{
			"APP_KEY":     model.EnvKeyStatus("empty"),
			"DB_PASSWORD": model.EnvKeyStatus("missing"),
			"APP_NAME":    model.EnvKeyStatus("present"),
		},
		Findings: []model.Finding{
			{
				ID:          "SEC-TEST-001",
				Category:    model.CatSecret,
				Ecosystem:   model.EcoCommon,
				Severity:    model.SevCritical,
				Status:      model.StatusFail,
				Title:       "Possible secret " + xss,
				Message:     "Found token near " + xss,
				Fix:         `Rotate key and remove "` + xss + `"`,
				File:        "src/" + xss + ".js",
				Line:        12,
				MatchMasked: "signing_key=z9Q2****",
				Source:      "yaml-rule",
			},
		},
		ShowScanStats:  true,
		FilesScanned:   12,
		FilesSkipped:   3,
		IgnoredMatches: 1,
	})
	if err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}

	out := buf.String()
	if strings.Contains(out, xss) {
		t.Fatalf("unescaped XSS payload found in HTML output")
	}
	if !strings.Contains(out, "&lt;script&gt;alert") {
		t.Fatalf("expected escaped script tag in HTML output")
	}
	if strings.Contains(out, "<script src=") || strings.Contains(out, "<link ") {
		t.Fatalf("HTML report must remain 100%% offline without external script/link tags")
	}
	for _, want := range []string{"APP_KEY", "DB_PASSWORD", "pdo_mysql", "signing_key=z9Q2****", "Exit Code: 1", "12"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in rendered HTML output", want)
		}
	}
}

func TestRenderHTMLValidEmptyFindings(t *testing.T) {
	var buf bytes.Buffer
	err := RenderHTML(&buf, HTMLInput{
		Title:       "Security Scan",
		ProjectName: "clean-repo",
		Host:        "linux/amd64",
		ToolVersion: "v1.0.0-test",
		ExitCode:    0,
		Findings:    nil,
	})
	if err != nil {
		t.Fatalf("RenderHTML failed on empty findings: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "No issues or findings reported.") {
		t.Fatalf("expected empty state message in HTML output")
	}
}

func TestRenderDiffHTML(t *testing.T) {
	var diff model.DiffResult
	diff.BaselineLabel = "laptop-a"
	diff.TargetLabel = "laptop-b"
	diff.MachineChanged = true
	diff.OSDiff.A = "windows/amd64"
	diff.OSDiff.B = "linux/amd64"
	diff.Findings.Added = []model.Finding{
		{
			ID:        "ENV-PHP-002",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoPHP,
			Severity:  model.SevHigh,
			Status:    model.StatusFail,
			Title:     "Missing PHP extension: pdo_mysql",
			Message:   "Extension missing on laptop-b.",
			Fix:       "Enable extension=pdo_mysql in php.ini.",
		},
	}
	diff.Findings.Resolved = []model.Finding{
		{
			ID:        "CFG-NODE-001",
			Category:  model.CatConfig,
			Ecosystem: model.EcoNode,
			Severity:  model.SevWarn,
			Status:    model.StatusWarn,
			Title:     "Multiple lockfiles detected",
			Message:   "Resolved in target.",
			Fix:       "Remove extra lockfile.",
		},
	}
	diff.Findings.Unchanged = []model.Finding{
		{
			ID:        "ENV-COM-001",
			Category:  model.CatEnvironment,
			Ecosystem: model.EcoCommon,
			Severity:  model.SevInfo,
			Status:    model.StatusPass,
			Title:     "Host platform detected",
			Message:   "OK",
			Fix:       "No action needed.",
		},
	}

	var fullBuf bytes.Buffer
	if err := RenderDiffHTML(&fullBuf, diff, "v1.0.0-test", false, 1); err != nil {
		t.Fatalf("RenderDiffHTML(full) failed: %v", err)
	}
	fullOut := fullBuf.String()
	for _, want := range []string{"laptop-a", "laptop-b", "OS/arch changed", "pdo_mysql", "Unchanged Findings (1)"} {
		if !strings.Contains(fullOut, want) {
			t.Errorf("expected %q in full diff HTML", want)
		}
	}

	var onlyBuf bytes.Buffer
	if err := RenderDiffHTML(&onlyBuf, diff, "v1.0.0-test", true, 1); err != nil {
		t.Fatalf("RenderDiffHTML(onlyChanges) failed: %v", err)
	}
	if strings.Contains(onlyBuf.String(), "Unchanged Findings") {
		t.Errorf("expected Unchanged Findings to be omitted when onlyChanges=true")
	}
}