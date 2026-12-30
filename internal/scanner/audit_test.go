package scanner

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestAuditFailureMessageDoesNotEchoProcessDiagnostics(t *testing.T) {
	sensitiveDiagnostic := "registry password=do-not-leak-token"
	message := auditFailureMessage("npm audit", errors.New(sensitiveDiagnostic))

	if strings.Contains(message, "do-not-leak-token") || strings.Contains(message, "registry") {
		t.Fatalf("audit failure message leaked raw process diagnostics: %q", message)
	}
	if !strings.Contains(message, "omitted") {
		t.Fatalf("expected explanation that process diagnostics are omitted, got %q", message)
	}
}

func TestAuditFailureMessageIdentifiesTimeoutWithoutRawOutput(t *testing.T) {
	message := auditFailureMessage("pip-audit", context.DeadlineExceeded)
	if !strings.Contains(message, "timed out") {
		t.Fatalf("expected timeout message, got %q", message)
	}
}
