package scanner

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/model"
)

func TestEntropyDetectsAndRedactsWithoutLeaking(t *testing.T) {
	dir := t.TempDir()
	fakeSecret := "z9Q2mK7xP4vN8wR1tY6bC3fH5jL0sD"
	src := "const signing_key = \"" + fakeSecret + "\"\n"
	src += "const example_token = \"your_api_key_placeholder_value_123456\"\n"
	src += "const ignored_token = \"aB3dE6fG9hJ2kL5mN8pQ1rS4tU7vW0\" // runcard-ignore: SEC-ENT-001\n"

	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	// .env must never be scanned.
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("API_KEY="+fakeSecret+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := Run(context.Background(), dir, config.Default(), Options{})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	rawJSON, err := json.Marshal(res.Findings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawJSON), fakeSecret) {
		t.Fatalf("raw secret leaked in findings JSON: %s", string(rawJSON))
	}

	foundEntropy := false
	for _, f := range res.Findings {
		if f.File == ".env" {
			t.Fatalf("unexpected finding from .env file: %+v", f)
		}
		if f.ID == "SEC-ENT-001" && f.Line == 1 {
			foundEntropy = true
			if !strings.Contains(f.MatchMasked, "****") {
				t.Fatalf("expected masked match, got %q", f.MatchMasked)
			}
		}
		if f.ID == "SEC-ENT-001" && f.Line != 1 {
			t.Fatalf("unexpected entropy finding on line %d: %+v", f.Line, f)
		}
	}
	if !foundEntropy {
		t.Fatalf("expected SEC-ENT-001 on line 1, got findings: %+v", res.Findings)
	}
}

func TestGoASTRulesAndSafeCases(t *testing.T) {
	dir := t.TempDir()
	code := `package sample

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
	"text/template"
)

func handler(w http.ResponseWriter, db *sql.DB, user string) {
	_ = md5.New()
	_ = template.New("x")
	_ = &tls.Config{InsecureSkipVerify: true}
	_ = exec.Command("sh", "-c", "echo "+user)
	_ = exec.Command("sh", "-c", "echo safe")
	_ = exec.Command("sh", "-c", "echo $1", "--", user)
	_, _ = db.Query("SELECT id FROM users " + "WHERE active = 1")
	_, _ = db.Query(fmt.Sprintf("SELECT * FROM users"))
	q := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", user)
	_, _ = db.Query(q)
	_, _ = db.Query("SELECT * FROM users WHERE name = $1", user)
	_ = w
}
`
	if err := os.WriteFile(filepath.Join(dir, "bad.go"), []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := Run(context.Background(), dir, config.Default(), Options{
		Ecosystems: []model.Ecosystem{model.EcoGo},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if res.Stats.FilesScanned != 1 {
		t.Fatalf("expected FilesScanned=1 (no double-counting .go), got %d", res.Stats.FilesScanned)
	}

	counts := make(map[string]int)
	for _, f := range res.Findings {
		if f.Source == "ast" {
			counts[f.ID]++
		}
	}
	for _, id := range []string{"SEC-GO-001", "SEC-GO-002", "SEC-GO-003", "SEC-GO-004", "SEC-GO-005"} {
		if counts[id] != 1 {
			t.Errorf("expected exactly 1 finding for %s, got %d (all: %+v)", id, counts[id], res.Findings)
		}
	}
}

func TestGoASTAddAssignSQLTaint(t *testing.T) {
	dir := t.TempDir()
	code := `package sample

import "database/sql"

func query(db *sql.DB, id string) {
	q := "SELECT * FROM users "
	q += "WHERE id = " + id
	_, _ = db.Query(q)

	safe := "SELECT id FROM users "
	safe += "WHERE active = 1"
	_, _ = db.Query(safe)
}
`
	if err := os.WriteFile(filepath.Join(dir, "taint.go"), []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := Run(context.Background(), dir, config.Default(), Options{
		Ecosystems: []model.Ecosystem{model.EcoGo},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	sqlCount := 0
	for _, f := range res.Findings {
		if f.ID == "SEC-GO-003" {
			sqlCount++
		}
	}
	if sqlCount != 1 {
		t.Fatalf("expected exactly 1 SEC-GO-003 for += taint, got %d (%+v)", sqlCount, res.Findings)
	}
}

func TestDisableRulesAppliesToEntropyAndGoAST(t *testing.T) {
	dir := t.TempDir()
	fakeSecret := "z9Q2mK7xP4vN8wR1tY6bC3fH5jL0sD"
	goSrc := `package sample

import (
	"crypto/md5"
	"crypto/tls"
)

func f() {
	_ = md5.New()
	_ = &tls.Config{InsecureSkipVerify: true}
}
`
	if err := os.WriteFile(filepath.Join(dir, "app.go"), []byte(goSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cfg.js"), []byte(`const signing_key = "`+fakeSecret+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Scanner.DisableRules = []string{"SEC-ENT-001", "SEC-GO-005"}

	res, err := Run(context.Background(), dir, cfg, Options{})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	foundGO001 := false
	for _, f := range res.Findings {
		if f.ID == "SEC-ENT-001" || f.ID == "SEC-GO-005" {
			t.Fatalf("disabled rule %s should not be reported: %+v", f.ID, f)
		}
		if f.ID == "SEC-GO-001" {
			foundGO001 = true
		}
	}
	if !foundGO001 {
		t.Fatalf("expected SEC-GO-001 to remain enabled, got %+v", res.Findings)
	}
}

func TestIgnoreDirectiveIgnoresHashInsideStringAndProseAll(t *testing.T) {
	line := `const s = "color:#fff runcard-ignore: SEC-JS-001"`
	d := parseIgnoreDirective(line)
	if !d.Empty() {
		t.Fatalf("expected empty ignore directive for '#' inside string literal, got %+v", d)
	}
	lineWithComment := `const s = "color:#fff" // runcard-ignore: SEC-JS-001`
	d2 := parseIgnoreDirective(lineWithComment)
	if !d2.Matches("SEC-JS-001") {
		t.Fatalf("expected SEC-JS-001 to match real trailing comment, got %+v", d2)
	}

	proseAll := `// runcard-ignore: SEC-GO-001 needed for all envs`
	d3 := parseIgnoreDirective(proseAll)
	if !d3.Matches("SEC-GO-001") || d3.Matches("SEC-ENT-001") {
		t.Fatalf("prose 'all' must not widen ignore directive: %+v", d3)
	}

	if isPureCommentLine("*ptr = 123") {
		t.Fatalf("pointer dereference should not be treated as pure comment line")
	}
	if isPureCommentLine("#[Route('/api/users')]") {
		t.Fatalf("PHP 8 attribute should not be treated as pure comment line")
	}
}

func TestRedactFindingsHardening(t *testing.T) {
	in := []model.Finding{
		{ID: "SEC-TEST-1", Category: model.CatSecret, MatchMasked: "sk-p****"},
		{ID: "SEC-TEST-2", Category: model.CatSecret, MatchMasked: "password=abc****realSecret123"},
		{ID: "SEC-TEST-3", Category: model.CatSecret, MatchMasked: `pwd = "my_very_secret_value"`},
		{ID: "SEC-TEST-4", Category: model.CatSecret, MatchMasked: "redis://:secret@host:6379#fragsecret"},
	}
	out := RedactFindings(in)
	if out[0].MatchMasked != "sk-p****" {
		t.Fatalf("already-masked value was altered: %q", out[0].MatchMasked)
	}
	if out[1].MatchMasked != "password=****" {
		t.Fatalf("embedded stars bypassed redaction: %q", out[1].MatchMasked)
	}
	if out[2].MatchMasked != "pwd=****" {
		t.Fatalf("pwd assignment leaked prefix: %q", out[2].MatchMasked)
	}
	if out[3].MatchMasked != "redis://****@host:6379#****" {
		t.Fatalf("URL fragment leaked secret: %q", out[3].MatchMasked)
	}
}