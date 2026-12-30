package snapshot

import (
	"cmp"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/ShadyyJoestar/RunCard/internal/model"
)

const SchemaVersion = "1.0"

type BuildInput struct {
	ToolVersion  string
	MachineLabel string
	OS           string
	Arch         string
	ProjectName  string
	Ecosystems   []model.Ecosystem
	Runtimes     map[string]model.RuntimeInfo
	Extensions   map[string][]string
	EnvKeys      map[string]model.EnvKeyStatus
	Findings     []model.Finding
	GeneratedAt  time.Time
}

func Build(in BuildInput) model.RunCardSnapshot {
	osName := strings.TrimSpace(in.OS)
	if osName == "" {
		osName = runtime.GOOS
	}
	arch := strings.TrimSpace(in.Arch)
	if arch == "" {
		arch = runtime.GOARCH
	}

	label := strings.TrimSpace(in.MachineLabel)
	if label == "" {
		// Snapshots are intended to be shared. Never include the local hostname
		// by default because it can contain a person's name or device identity.
		label = fmt.Sprintf("%s-%s", osName, arch)
	}

	toolVer := strings.TrimPrefix(strings.TrimSpace(in.ToolVersion), "v")
	if toolVer == "" {
		toolVer = "0.1.0-dev"
	}

	ts := in.GeneratedAt.UTC()
	if in.GeneratedAt.IsZero() {
		ts = time.Now().UTC()
	}

	ecos := dedupeSortedEcosystems(in.Ecosystems)
	runtimes := make(map[string]model.RuntimeInfo, len(in.Runtimes))
	for k, v := range in.Runtimes {
		runtimes[k] = v
	}

	extensions := make(map[string][]string, len(in.Extensions))
	for k, list := range in.Extensions {
		extensions[k] = dedupeSortedStrings(list)
	}

	envKeys := make(map[string]model.EnvKeyStatus, len(in.EnvKeys))
	for k, v := range in.EnvKeys {
		envKeys[k] = v
	}

	findings := make([]model.Finding, len(in.Findings))
	copy(findings, in.Findings)
	sortFindings(findings)

	return model.RunCardSnapshot{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   ts.Format(time.RFC3339),
		ToolVersion:   toolVer,
		Machine: model.MachineInfo{
			Label: label,
			OS:    osName,
			Arch:  arch,
		},
		Project: model.ProjectInfo{
			Name:       strings.TrimSpace(in.ProjectName),
			Ecosystems: ecos,
		},
		Runtimes:   runtimes,
		Extensions: extensions,
		EnvKeys:    envKeys,
		Findings:   findings,
		Summary:    summarizeFindings(findings),
	}
}

func summarizeFindings(findings []model.Finding) model.SnapshotSummary {
	var sum model.SnapshotSummary
	for _, f := range findings {
		switch f.Status {
		case model.StatusPass:
			sum.Pass++
		case model.StatusWarn:
			sum.Warn++
		case model.StatusFail:
			sum.Fail++
		case model.StatusSkipped:
			sum.Skipped++
		}
	}
	return sum
}

func dedupeSortedStrings(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, item := range in {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	slices.Sort(out)
	return out
}

func dedupeSortedEcosystems(in []model.Ecosystem) []model.Ecosystem {
	out := make([]model.Ecosystem, 0, len(in))
	seen := make(map[model.Ecosystem]struct{}, len(in))
	for _, eco := range in {
		if _, ok := seen[eco]; ok {
			continue
		}
		seen[eco] = struct{}{}
		out = append(out, eco)
	}
	slices.Sort(out)
	return out
}

func sortFindings(findings []model.Finding) {
	slices.SortStableFunc(findings, func(a, b model.Finding) int {
		if c := cmp.Compare(a.ID, b.ID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.File, b.File); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Line, b.Line); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Title, b.Title); c != 0 {
			return c
		}
		return cmp.Compare(a.Status, b.Status)
	})
}
