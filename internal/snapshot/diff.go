package snapshot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/ShadyyJoestar/RunCard/internal/model"
)

const maxSnapshotBytes int64 = 16 << 20 // 16 MiB; snapshots should remain small, shareable JSON.

func LoadSnapshot(path string) (model.RunCardSnapshot, error) {
	pathInfo, err := os.Stat(path)
	if err != nil {
		return model.RunCardSnapshot{}, fmt.Errorf("inspect snapshot %s: %w", path, err)
	}
	if !pathInfo.Mode().IsRegular() {
		return model.RunCardSnapshot{}, fmt.Errorf("snapshot %s is not a regular file", path)
	}

	file, err := os.Open(path)
	if err != nil {
		return model.RunCardSnapshot{}, fmt.Errorf("open snapshot %s: %w", path, err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return model.RunCardSnapshot{}, fmt.Errorf("inspect opened snapshot %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return model.RunCardSnapshot{}, fmt.Errorf("snapshot %s is not a regular file", path)
	}
	if info.Size() > maxSnapshotBytes {
		return model.RunCardSnapshot{}, fmt.Errorf("snapshot %s is too large (%d bytes; maximum %d)", path, info.Size(), maxSnapshotBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(file, maxSnapshotBytes+1))
	if err != nil {
		return model.RunCardSnapshot{}, fmt.Errorf("read snapshot %s: %w", path, err)
	}
	if int64(len(raw)) > maxSnapshotBytes {
		return model.RunCardSnapshot{}, fmt.Errorf("snapshot %s exceeds the maximum size of %d bytes", path, maxSnapshotBytes)
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})

	var snap model.RunCardSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return model.RunCardSnapshot{}, fmt.Errorf("parse snapshot %s: %w", path, err)
	}
	if snap.SchemaVersion != SchemaVersion {
		return model.RunCardSnapshot{}, fmt.Errorf(
			"unsupported schema_version %q in %s (expected %q)",
			snap.SchemaVersion, path, SchemaVersion,
		)
	}

	if snap.Project.Ecosystems == nil {
		snap.Project.Ecosystems = []model.Ecosystem{}
	}
	if snap.Runtimes == nil {
		snap.Runtimes = make(map[string]model.RuntimeInfo)
	}
	if snap.Extensions == nil {
		snap.Extensions = make(map[string][]string)
	}
	for k, v := range snap.Extensions {
		if v == nil {
			snap.Extensions[k] = []string{}
		}
	}
	if snap.EnvKeys == nil {
		snap.EnvKeys = make(map[string]model.EnvKeyStatus)
	}
	if snap.Findings == nil {
		snap.Findings = []model.Finding{}
	}
	return snap, nil
}

func Compare(a, b model.RunCardSnapshot) model.DiffResult {
	baseLabel := a.Machine.Label
	if baseLabel == "" {
		baseLabel = "baseline"
	}
	targetLabel := b.Machine.Label
	if targetLabel == "" {
		targetLabel = "target"
	}

	osA := a.Machine.OS + "/" + a.Machine.Arch
	osB := b.Machine.OS + "/" + b.Machine.Arch

	return model.DiffResult{
		SchemaVersion:  SchemaVersion,
		BaselineLabel:  baseLabel,
		TargetLabel:    targetLabel,
		MachineChanged: osA != osB,
		OSDiff: model.OSDiff{
			A: osA,
			B: osB,
		},
		Runtimes:   diffRuntimes(a.Runtimes, b.Runtimes),
		Extensions: diffExtensions(a.Extensions, b.Extensions),
		EnvKeys:    diffEnvKeys(a.EnvKeys, b.EnvKeys),
		Findings:   diffFindings(a.Findings, b.Findings),
	}
}

func HasDiff(d model.DiffResult) bool {
	if d.MachineChanged {
		return true
	}
	for _, r := range d.Runtimes {
		if r.Status != "match" {
			return true
		}
	}
	for _, ext := range d.Extensions {
		if len(ext.MissingInB) > 0 || len(ext.ExtraInB) > 0 {
			return true
		}
	}
	for _, env := range d.EnvKeys {
		if env.Change != "same" {
			return true
		}
	}
	return len(d.Findings.Added) > 0 || len(d.Findings.Resolved) > 0
}

func FilterChangesOnly(d model.DiffResult) model.DiffResult {
	out := model.DiffResult{
		SchemaVersion:  d.SchemaVersion,
		BaselineLabel:  d.BaselineLabel,
		TargetLabel:    d.TargetLabel,
		MachineChanged: d.MachineChanged,
		OSDiff:         d.OSDiff,
		Runtimes:       make([]model.RuntimeDiff, 0),
		Extensions:     make(map[string]model.ExtensionDiff),
		EnvKeys:        make([]model.EnvKeyDiff, 0),
		Findings: model.FindingsDiff{
			Added:     append([]model.Finding{}, d.Findings.Added...),
			Resolved:  append([]model.Finding{}, d.Findings.Resolved...),
			Unchanged: []model.Finding{},
		},
	}

	for _, r := range d.Runtimes {
		if r.Status != "match" {
			out.Runtimes = append(out.Runtimes, r)
		}
	}
	for eco, ext := range d.Extensions {
		if len(ext.MissingInB) > 0 || len(ext.ExtraInB) > 0 {
			out.Extensions[eco] = model.ExtensionDiff{
				Common:     []string{},
				MissingInB: append([]string{}, ext.MissingInB...),
				ExtraInB:   append([]string{}, ext.ExtraInB...),
			}
		}
	}
	for _, env := range d.EnvKeys {
		if env.Change != "same" {
			out.EnvKeys = append(out.EnvKeys, env)
		}
	}
	return out
}

func diffRuntimes(a, b map[string]model.RuntimeInfo) []model.RuntimeDiff {
	toolSet := make(map[string]struct{}, len(a)+len(b))
	for t := range a {
		toolSet[t] = struct{}{}
	}
	for t := range b {
		toolSet[t] = struct{}{}
	}
	tools := make([]string, 0, len(toolSet))
	for t := range toolSet {
		tools = append(tools, t)
	}
	slices.Sort(tools)

	rows := make([]model.RuntimeDiff, 0, len(tools))
	for _, tool := range tools {
		ra, okA := a[tool]
		rb, okB := b[tool]
		switch {
		case okA && !okB:
			rows = append(rows, model.RuntimeDiff{
				Tool:      tool,
				AVersion:  ra.Version,
				ARequired: ra.Required,
				Status:    "only_a",
				AStatus:   ra.Status,
			})
		case !okA && okB:
			rows = append(rows, model.RuntimeDiff{
				Tool:      tool,
				BVersion:  rb.Version,
				BRequired: rb.Required,
				Status:    "only_b",
				BStatus:   rb.Status,
			})
		default:
			status := "mismatch"
			if ra.Version == rb.Version &&
				ra.Required == rb.Required &&
				ra.Status == rb.Status {
				status = "match"
			}
			rows = append(rows, model.RuntimeDiff{
				Tool:      tool,
				AVersion:  ra.Version,
				BVersion:  rb.Version,
				ARequired: ra.Required,
				BRequired: rb.Required,
				Status:    status,
				AStatus:   ra.Status,
				BStatus:   rb.Status,
			})
		}
	}
	return rows
}

func diffExtensions(a, b map[string][]string) map[string]model.ExtensionDiff {
	ecoSet := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		ecoSet[k] = struct{}{}
	}
	for k := range b {
		ecoSet[k] = struct{}{}
	}

	out := make(map[string]model.ExtensionDiff, len(ecoSet))
	for eco := range ecoSet {
		setA := make(map[string]struct{}, len(a[eco]))
		for _, item := range a[eco] {
			setA[item] = struct{}{}
		}
		setB := make(map[string]struct{}, len(b[eco]))
		for _, item := range b[eco] {
			setB[item] = struct{}{}
		}

		common := make([]string, 0)
		missingInB := make([]string, 0)
		extraInB := make([]string, 0)

		for item := range setA {
			if _, ok := setB[item]; ok {
				common = append(common, item)
			} else {
				missingInB = append(missingInB, item)
			}
		}
		for item := range setB {
			if _, ok := setA[item]; !ok {
				extraInB = append(extraInB, item)
			}
		}
		slices.Sort(common)
		slices.Sort(missingInB)
		slices.Sort(extraInB)

		out[eco] = model.ExtensionDiff{
			Common:     common,
			MissingInB: missingInB,
			ExtraInB:   extraInB,
		}
	}
	return out
}

func diffEnvKeys(a, b map[string]model.EnvKeyStatus) []model.EnvKeyDiff {
	keySet := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		keySet[k] = struct{}{}
	}
	for k := range b {
		keySet[k] = struct{}{}
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	rows := make([]model.EnvKeyDiff, 0, len(keys))
	for _, k := range keys {
		va, okA := a[k]
		if !okA {
			va = model.EnvMissing
		}
		vb, okB := b[k]
		if !okB {
			vb = model.EnvMissing
		}
		change := "same"
		if va != vb {
			if envRank(vb) < envRank(va) {
				change = "regressed"
			} else {
				change = "improved"
			}
		}
		rows = append(rows, model.EnvKeyDiff{
			Key:    k,
			A:      va,
			B:      vb,
			Change: change,
		})
	}
	return rows
}

func envRank(s model.EnvKeyStatus) int {
	switch s {
	case model.EnvPresent:
		return 2
	case model.EnvEmpty:
		return 1
	default:
		return 0
	}
}

func diffFindings(a, b []model.Finding) model.FindingsDiff {
	groupA := make(map[string][]model.Finding)
	for _, f := range a {
		k := findingKey(f)
		groupA[k] = append(groupA[k], f)
	}
	groupB := make(map[string][]model.Finding)
	for _, f := range b {
		k := findingKey(f)
		groupB[k] = append(groupB[k], f)
	}

	keySet := make(map[string]struct{}, len(groupA)+len(groupB))
	for k := range groupA {
		keySet[k] = struct{}{}
	}
	for k := range groupB {
		keySet[k] = struct{}{}
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	added := make([]model.Finding, 0)
	resolved := make([]model.Finding, 0)
	unchanged := make([]model.Finding, 0)

	for _, k := range keys {
		listA := groupA[k]
		listB := groupB[k]
		sortFindings(listA)
		sortFindings(listB)

		commonCount := min(len(listA), len(listB))
		unchanged = append(unchanged, listB[:commonCount]...)
		if len(listB) > commonCount {
			added = append(added, listB[commonCount:]...)
		}
		if len(listA) > commonCount {
			resolved = append(resolved, listA[commonCount:]...)
		}
	}

	sortFindings(added)
	sortFindings(resolved)
	sortFindings(unchanged)

	return model.FindingsDiff{
		Added:     added,
		Resolved:  resolved,
		Unchanged: unchanged,
	}
}

func findingKey(f model.Finding) string {
	return f.ID + "::" + f.File + "::" + string(f.Severity) + "::" + string(f.Status) + "::" + f.Title
}
