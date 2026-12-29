package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/model"
)

func TestExampleEnvSkipsGenericEntropyButKeepsCuratedSecretRules(t *testing.T) {
	dir := t.TempDir()

	templateContent := strings.Join([]string{
		`POSTGRES_PASSWORD="z9Q2mK7xP4vN8wR1tY6bC3fH5jL0sD"`,
		`AWS_ACCESS_KEY_ID="AKIA1234567890ABCDEF"`,
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, ".env.example"), []byte(templateContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// A high-entropy assignment in an ordinary script remains in scope.
	// This prevents the template exception from becoming a global entropy bypass.
	scriptContent := `$GS_SESSION_SECRET = "z9Q2mK7xP4vN8wR1tY6bC3fH5jL0sD"` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "run.ps1"), []byte(scriptContent), 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := Run(context.Background(), dir, config.Default(), Options{})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	foundCuratedAWS := false
	foundEntropyInTemplate := false
	foundEntropyInScript := false
	for _, finding := range result.Findings {
		switch {
		case finding.ID == "SEC-SEC-001" && finding.File == ".env.example":
			foundCuratedAWS = true
		case finding.ID == "SEC-ENT-001" && finding.File == ".env.example":
			foundEntropyInTemplate = true
		case finding.ID == "SEC-ENT-001" && finding.File == "run.ps1":
			foundEntropyInScript = true
		}
	}

	if !foundCuratedAWS {
		t.Fatal("expected the curated AWS token rule to continue scanning .env.example")
	}
	if foundEntropyInTemplate {
		t.Fatal("generic entropy heuristic must not report values from .env.example")
	}
	if !foundEntropyInScript {
		t.Fatal("expected generic entropy detection to remain active for run.ps1")
	}
}

func TestGoCryptoContextDoesNotFlagTOTPButFlagsRawSHA1(t *testing.T) {
	dir := t.TempDir()

	totpSource := `package sample

import (
	"crypto/hmac"
	"crypto/sha1"
)

func generateTOTP(key, message []byte) []byte {
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(message)
	return mac.Sum(nil)
}

func sha1DigestSize() int {
	return sha1.Size
}
`
	if err := os.WriteFile(filepath.Join(dir, "totp.go"), []byte(totpSource), 0o600); err != nil {
		t.Fatal(err)
	}

	rawSource := `package sample

import "crypto/sha1"

func fingerprint(data []byte) [sha1.Size]byte {
	return sha1.Sum(data)
}
`
	if err := os.WriteFile(filepath.Join(dir, "raw.go"), []byte(rawSource), 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := Run(context.Background(), dir, config.Default(), Options{
		Ecosystems: []model.Ecosystem{model.EcoGo},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	var cryptoFindings []model.Finding
	for _, finding := range result.Findings {
		if finding.ID == "SEC-GO-005" {
			cryptoFindings = append(cryptoFindings, finding)
		}
	}

	if len(cryptoFindings) != 1 {
		t.Fatalf("expected one direct SHA-1 finding, got %d: %+v", len(cryptoFindings), cryptoFindings)
	}
	if cryptoFindings[0].File != "raw.go" {
		t.Fatalf("expected raw.go finding, got %+v", cryptoFindings[0])
	}
	if cryptoFindings[0].Line != 6 {
		t.Fatalf("expected finding on direct sha1.Sum call at line 6, got %+v", cryptoFindings[0])
	}
	if strings.Contains(cryptoFindings[0].Message, "HMAC-SHA-1 used as the hash callback") == false {
		t.Fatal("finding should explain that the standard TOTP/HOTP HMAC callback is treated separately")
	}
}
