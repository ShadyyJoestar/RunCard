package snapshot

import (
	"testing"
)

func TestBuildUsesNonIdentifyingDefaultMachineLabel(t *testing.T) {
	snap := Build(BuildInput{
		OS:   "windows",
		Arch: "amd64",
	})

	if got, want := snap.Machine.Label, "windows-amd64"; got != want {
		t.Fatalf("default machine label = %q, want %q", got, want)
	}
}

func TestBuildPreservesExplicitMachineLabel(t *testing.T) {
	snap := Build(BuildInput{
		MachineLabel: "laptop-a",
		OS:           "linux",
		Arch:         "arm64",
	})

	if got, want := snap.Machine.Label, "laptop-a"; got != want {
		t.Fatalf("machine label = %q, want %q", got, want)
	}
}
