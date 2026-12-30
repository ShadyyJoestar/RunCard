package snapshot

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ShadyyJoestar/RunCard/internal/model"
)

func TestRuntimeDiffIncludesReadinessAndRequirementChanges(t *testing.T) {
	a := model.RunCardSnapshot{
		Machine: model.MachineInfo{Label: "baseline", OS: "windows", Arch: "amd64"},
		Runtimes: map[string]model.RuntimeInfo{
			"php": {
				Tool: "php", Version: "8.3.1", Required: "^8.2", Status: model.StatusPass,
			},
		},
	}
	b := model.RunCardSnapshot{
		Machine: model.MachineInfo{Label: "target", OS: "windows", Arch: "amd64"},
		Runtimes: map[string]model.RuntimeInfo{
			"php": {
				Tool: "php", Version: "8.3.1", Required: "^8.4", Status: model.StatusFail,
			},
		},
	}

	result := Compare(a, b)
	if len(result.Runtimes) != 1 {
		t.Fatalf("expected one runtime diff, got %d", len(result.Runtimes))
	}
	got := result.Runtimes[0]
	if got.Status != "mismatch" {
		t.Fatalf("same version but different readiness should be mismatch, got %q", got.Status)
	}
	if got.ARequired != "^8.2" || got.BRequired != "^8.4" {
		t.Fatalf("requirements not preserved in diff: %#v", got)
	}
	if got.AStatus != model.StatusPass || got.BStatus != model.StatusFail {
		t.Fatalf("readiness statuses not preserved in diff: %#v", got)
	}
	if !HasDiff(result) {
		t.Fatal("HasDiff should detect runtime readiness drift")
	}
}

func TestRuntimeDiffMatchesOnlyWhenVersionRequirementAndStatusMatch(t *testing.T) {
	a := map[string]model.RuntimeInfo{
		"node": {Tool: "node", Version: "22.1.0", Required: ">=20", Status: model.StatusPass},
	}
	b := map[string]model.RuntimeInfo{
		"node": {Tool: "node", Version: "22.1.0", Required: ">=20", Status: model.StatusPass},
	}

	rows := diffRuntimes(a, b)
	if len(rows) != 1 || rows[0].Status != "match" {
		t.Fatalf("expected exact runtime match, got %#v", rows)
	}
}

func TestLoadSnapshotRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversized.json")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxSnapshotBytes + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := LoadSnapshot(path); err == nil {
		t.Fatal("expected oversized snapshot to be rejected")
	}
}

func TestLoadSnapshotRejectsNonRegularPath(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadSnapshot(dir); err == nil {
		t.Fatal("expected directory path to be rejected")
	}
}
