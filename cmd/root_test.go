package cmd

import (
	"reflect"
	"testing"

	"github.com/ShadyyJoestar/RunCard/internal/model"
)

func TestScannerEcosystemsPreservesExplicitSelection(t *testing.T) {
	detected := []model.Ecosystem{model.EcoPHP}

	got := scannerEcosystems(detected, "node")
	want := []model.Ecosystem{model.EcoNode}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("scannerEcosystems() = %#v, want %#v", got, want)
	}
}

func TestScannerEcosystemsIncludesCommonAndDeduplicates(t *testing.T) {
	got := scannerEcosystems(nil, "node, common, node")
	want := []model.Ecosystem{model.EcoCommon, model.EcoNode}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("scannerEcosystems() = %#v, want %#v", got, want)
	}
}

func TestScannerEcosystemsUsesDetectedWhenNoFilter(t *testing.T) {
	detected := []model.Ecosystem{model.EcoPHP, model.EcoGo}
	got := scannerEcosystems(detected, "")
	want := []model.Ecosystem{model.EcoGo, model.EcoPHP}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("scannerEcosystems() = %#v, want %#v", got, want)
	}

	// The helper must not alias its input slice.
	got[0] = model.EcoNode
	if detected[0] != model.EcoPHP {
		t.Fatal("scannerEcosystems mutated the detected ecosystem slice")
	}
}
