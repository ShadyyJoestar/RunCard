package discovery

import "testing"

func TestValidateOnlyFilterAcceptsCommon(t *testing.T) {
	if err := ValidateOnlyFilter("common,node"); err != nil {
		t.Fatalf("expected common,node to be valid, got %v", err)
	}
}

func TestValidateOnlyFilterRejectsOnlySeparators(t *testing.T) {
	if err := ValidateOnlyFilter(" , , "); err == nil {
		t.Fatal("expected a filter containing no ecosystems to be rejected")
	}
}

func TestValidateOnlyFilterRejectsUnknownEcosystem(t *testing.T) {
	if err := ValidateOnlyFilter("node,rust"); err == nil {
		t.Fatal("expected unknown ecosystem to be rejected")
	}
}
