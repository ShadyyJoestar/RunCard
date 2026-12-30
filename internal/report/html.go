package report

import (
	"bytes"
	"cmp"
	"embed"
	"fmt"
	"html/template"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/ShadyyJoestar/RunCard/internal/model"
)

//go:embed templates/report.html.tmpl
var reportTemplateFS embed.FS

var reportTemplate = template.Must(template.ParseFS(reportTemplateFS, "templates/report.html.tmpl"))

type HTMLInput struct {
	Title          string
	ProjectName    string
	Ecosystems     []model.Ecosystem
	Host           string
	ToolVersion    string
	GeneratedAt    string
	ExitCode       int
	Runtimes       map[string]model.RuntimeInfo
	Extensions     map[string][]string
	EnvKeys        map[string]model.EnvKeyStatus
	Findings       []model.Finding
	ShowScanStats  bool
	FilesScanned   int
	FilesSkipped   int
	IgnoredMatches int
}

type htmlViewData struct {
	IsDiff         bool
	Title          string
	ProjectName    string
	EcosystemLabel string
	Host           string
	ToolVersion    string
	GeneratedAt    string
	ExitCode       int
	Summary        model.SnapshotSummary
	ShowScanStats  bool
	FilesScanned   int
	FilesSkipped   int
	IgnoredMatches int
	Runtimes       []htmlRuntimeRow
	Extensions     []htmlExtensionRow
	EnvKeys        []htmlEnvKeyRow
	Findings       []htmlFindingItem
	EmptyFindings  bool

	BaselineLabel     string
	TargetLabel       string
	BaselineOS        string
	TargetOS          string
	MachineChanged    bool
	OnlyChanges       bool
	RuntimeMismatches int
	MissingExtCount   int
	EnvRegressed      int
	AddedCount        int
	ResolvedCount     int
	UnchangedCount    int
	DiffRuntimes      []htmlDiffRuntimeRow
	DiffExtensions    []htmlDiffExtensionRow
	DiffEnvKeys       []htmlDiffEnvKeyRow
	AddedFindings     []htmlFindingItem
	ResolvedFindings  []htmlFindingItem
	UnchangedFindings []htmlFindingItem
}

type htmlRuntimeRow struct {
	Tool     string
	Version  string
	Required string
	Status   string
}

type htmlExtensionRow struct {
	Ecosystem string
	Items     []string
}

type htmlEnvKeyRow struct {
	Key    string
	Status string
}

type htmlDiffRuntimeRow struct {
	Tool      string
	AVersion  string
	BVersion  string
	ARequired string
	BRequired string
	AStatus   string
	BStatus   string
	Badge     string
	Detail    string
}

type htmlDiffExtensionRow struct {
	Ecosystem   string
	MissingInB  []string
	ExtraInB    []string
	CommonCount int
}

type htmlDiffEnvKeyRow struct {
	Key    string
	A      string
	B      string
	Change string
	Badge  string
}

type htmlFindingItem struct {
	ID          string
	Category    string
	Ecosystem   string
	Severity    string
	Status      string
	Title       string
	Message     string
	Fix         string
	HasFix      bool
	Location    string
	MatchMasked string
	Source      string
	SearchBlob  string
	Expanded    bool
}

func RenderHTML(w io.Writer, in HTMLInput) error {
	title := strings.TrimSpace(in.Title)
	if title == "" {
		title = "Environment & Readiness Report"
	}
	genAt := strings.TrimSpace(in.GeneratedAt)
	if genAt == "" {
		genAt = time.Now().UTC().Format(time.RFC3339)
	}
	project := strings.TrimSpace(in.ProjectName)
	if project == "" {
		project = "unknown"
	}
	host := strings.TrimSpace(in.Host)
	if host == "" {
		host = "unknown"
	}

	ecoNames := make([]string, 0, len(in.Ecosystems))
	for _, eco := range in.Ecosystems {
		if eco != "" {
			ecoNames = append(ecoNames, string(eco))
		}
	}
	slices.Sort(ecoNames)
	ecoLabel := "none detected (common / all rules)"
	if len(ecoNames) > 0 {
		ecoLabel = strings.Join(ecoNames, ", ")
	}

	sortedFindings := sortFindingsForHTML(in.Findings)
	items := make([]htmlFindingItem, 0, len(sortedFindings))
	for _, f := range sortedFindings {
		items = append(items, toHTMLFinding(f, f.Status == model.StatusFail || f.Status == model.StatusWarn))
	}

	data := htmlViewData{
		IsDiff:         false,
		Title:          title,
		ProjectName:    project,
		EcosystemLabel: ecoLabel,
		Host:           host,
		ToolVersion:    in.ToolVersion,
		GeneratedAt:    genAt,
		ExitCode:       in.ExitCode,
		Summary:        Summarize(in.Findings),
		ShowScanStats:  in.ShowScanStats,
		FilesScanned:   in.FilesScanned,
		FilesSkipped:   in.FilesSkipped,
		IgnoredMatches: in.IgnoredMatches,
		Runtimes:       buildRuntimeRows(in.Runtimes),
		Extensions:     buildExtensionRows(in.Extensions),
		EnvKeys:        buildEnvKeyRows(in.EnvKeys),
		Findings:       items,
		EmptyFindings:  len(items) == 0,
	}

	return executeHTML(w, data)
}

func RenderDiffHTML(
	w io.Writer,
	diff model.DiffResult,
	toolVersion string,
	onlyChanges bool,
	exitCode int,
) error {
	runtimeMismatches := 0
	diffRuntimes := make([]htmlDiffRuntimeRow, 0, len(diff.Runtimes))
	for _, r := range diff.Runtimes {
		badge := "pass"
		detail := "match"
		switch r.Status {
		case "mismatch":
			badge = "fail"
			detail = "mismatch"
			runtimeMismatches++
		case "only_a":
			badge = "warn"
			detail = "missing in target"
			runtimeMismatches++
		case "only_b":
			badge = "skipped"
			detail = "only in target"
		}
		if onlyChanges && r.Status == "match" {
			continue
		}
		diffRuntimes = append(diffRuntimes, htmlDiffRuntimeRow{
			Tool:      r.Tool,
			AVersion:  emptyDash(r.AVersion),
			BVersion:  emptyDash(r.BVersion),
			ARequired: emptyDash(r.ARequired),
			BRequired: emptyDash(r.BRequired),
			AStatus:   emptyDash(string(r.AStatus)),
			BStatus:   emptyDash(string(r.BStatus)),
			Badge:     badge,
			Detail:    detail,
		})
	}

	missingExtCount := 0
	ecos := make([]string, 0, len(diff.Extensions))
	for eco := range diff.Extensions {
		ecos = append(ecos, eco)
	}
	slices.Sort(ecos)
	diffExts := make([]htmlDiffExtensionRow, 0, len(ecos))
	for _, eco := range ecos {
		ext := diff.Extensions[eco]
		missingExtCount += len(ext.MissingInB)
		if onlyChanges && len(ext.MissingInB) == 0 && len(ext.ExtraInB) == 0 {
			continue
		}
		missing := slices.Clone(ext.MissingInB)
		extra := slices.Clone(ext.ExtraInB)
		slices.Sort(missing)
		slices.Sort(extra)
		diffExts = append(diffExts, htmlDiffExtensionRow{
			Ecosystem:   eco,
			MissingInB:  missing,
			ExtraInB:    extra,
			CommonCount: len(ext.Common),
		})
	}

	envRegressed := 0
	diffEnv := make([]htmlDiffEnvKeyRow, 0, len(diff.EnvKeys))
	for _, e := range diff.EnvKeys {
		badge := "skipped"
		switch e.Change {
		case "regressed":
			badge = "fail"
			envRegressed++
		case "improved":
			badge = "pass"
		}
		if onlyChanges && e.Change == "same" {
			continue
		}
		diffEnv = append(diffEnv, htmlDiffEnvKeyRow{
			Key:    e.Key,
			A:      emptyDash(string(e.A)),
			B:      emptyDash(string(e.B)),
			Change: emptyDash(e.Change),
			Badge:  badge,
		})
	}

	added := make([]htmlFindingItem, 0, len(diff.Findings.Added))
	for _, f := range sortFindingsForHTML(diff.Findings.Added) {
		added = append(added, toHTMLFinding(f, f.Status == model.StatusFail || f.Status == model.StatusWarn))
	}
	resolved := make([]htmlFindingItem, 0, len(diff.Findings.Resolved))
	for _, f := range sortFindingsForHTML(diff.Findings.Resolved) {
		resolved = append(resolved, toHTMLFinding(f, false))
	}
	unchanged := make([]htmlFindingItem, 0)
	if !onlyChanges {
		unchanged = make([]htmlFindingItem, 0, len(diff.Findings.Unchanged))
		for _, f := range sortFindingsForHTML(diff.Findings.Unchanged) {
			unchanged = append(unchanged, toHTMLFinding(f, false))
		}
	}

	data := htmlViewData{
		IsDiff:            true,
		Title:             "Snapshot Diff Report",
		ToolVersion:       toolVersion,
		GeneratedAt:       time.Now().UTC().Format(time.RFC3339),
		ExitCode:          exitCode,
		BaselineLabel:     emptyDash(diff.BaselineLabel),
		TargetLabel:       emptyDash(diff.TargetLabel),
		BaselineOS:        emptyDash(diff.OSDiff.A),
		TargetOS:          emptyDash(diff.OSDiff.B),
		MachineChanged:    diff.MachineChanged,
		OnlyChanges:       onlyChanges,
		RuntimeMismatches: runtimeMismatches,
		MissingExtCount:   missingExtCount,
		EnvRegressed:      envRegressed,
		AddedCount:        len(diff.Findings.Added),
		ResolvedCount:     len(diff.Findings.Resolved),
		UnchangedCount:    len(diff.Findings.Unchanged),
		DiffRuntimes:      diffRuntimes,
		DiffExtensions:    diffExts,
		DiffEnvKeys:       diffEnv,
		AddedFindings:     added,
		ResolvedFindings:  resolved,
		UnchangedFindings: unchanged,
	}

	return executeHTML(w, data)
}

func executeHTML(w io.Writer, data htmlViewData) error {
	var buf bytes.Buffer
	if err := reportTemplate.Execute(&buf, data); err != nil {
		return fmt.Errorf("render HTML report: %w", err)
	}
	_, err := w.Write(buf.Bytes())
	return err
}

func buildRuntimeRows(runtimes map[string]model.RuntimeInfo) []htmlRuntimeRow {
	if len(runtimes) == 0 {
		return nil
	}
	keys := make([]string, 0, len(runtimes))
	for k := range runtimes {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	rows := make([]htmlRuntimeRow, 0, len(keys))
	for _, k := range keys {
		r := runtimes[k]
		tool := r.Tool
		if tool == "" {
			tool = k
		}
		rows = append(rows, htmlRuntimeRow{
			Tool:     tool,
			Version:  emptyDash(r.Version),
			Required: emptyDash(r.Required),
			Status:   string(r.Status),
		})
	}
	return rows
}

func buildExtensionRows(exts map[string][]string) []htmlExtensionRow {
	if len(exts) == 0 {
		return nil
	}
	ecos := make([]string, 0, len(exts))
	for eco, items := range exts {
		if len(items) > 0 {
			ecos = append(ecos, eco)
		}
	}
	if len(ecos) == 0 {
		return nil
	}
	slices.Sort(ecos)
	rows := make([]htmlExtensionRow, 0, len(ecos))
	for _, eco := range ecos {
		copied := slices.Clone(exts[eco])
		slices.Sort(copied)
		rows = append(rows, htmlExtensionRow{
			Ecosystem: eco,
			Items:     copied,
		})
	}
	return rows
}

func buildEnvKeyRows(envKeys map[string]model.EnvKeyStatus) []htmlEnvKeyRow {
	if len(envKeys) == 0 {
		return nil
	}
	keys := make([]string, 0, len(envKeys))
	for k := range envKeys {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	rows := make([]htmlEnvKeyRow, 0, len(keys))
	for _, k := range keys {
		rows = append(rows, htmlEnvKeyRow{
			Key:    k,
			Status: string(envKeys[k]),
		})
	}
	return rows
}

func toHTMLFinding(f model.Finding, expanded bool) htmlFindingItem {
	loc := strings.TrimSpace(f.File)
	if loc != "" && f.Line > 0 {
		loc = fmt.Sprintf("%s:%d", loc, f.Line)
	}
	fix := strings.TrimSpace(f.Fix)
	hasFix := fix != "" && !strings.EqualFold(fix, "No action needed.")
	searchParts := []string{
		f.ID, f.Title, f.Message, fix, loc,
		string(f.Ecosystem), string(f.Category), string(f.Severity), string(f.Status), f.Source,
	}
	return htmlFindingItem{
		ID:          f.ID,
		Category:    string(f.Category),
		Ecosystem:   string(f.Ecosystem),
		Severity:    string(f.Severity),
		Status:      string(f.Status),
		Title:       f.Title,
		Message:     f.Message,
		Fix:         fix,
		HasFix:      hasFix,
		Location:    loc,
		MatchMasked: strings.TrimSpace(f.MatchMasked),
		Source:      strings.TrimSpace(f.Source),
		SearchBlob:  strings.ToLower(strings.Join(searchParts, " ")),
		Expanded:    expanded,
	}
}

func sortFindingsForHTML(in []model.Finding) []model.Finding {
	out := slices.Clone(in)
	slices.SortStableFunc(out, func(a, b model.Finding) int {
		if c := cmp.Compare(statusPriority(a.Status), statusPriority(b.Status)); c != 0 {
			return c
		}
		if c := cmp.Compare(sevPriority(a.Severity), sevPriority(b.Severity)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ID, b.ID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.File, b.File); c != 0 {
			return c
		}
		return cmp.Compare(a.Line, b.Line)
	})
	return out
}

func statusPriority(s model.CheckStatus) int {
	switch s {
	case model.StatusFail:
		return 0
	case model.StatusWarn:
		return 1
	case model.StatusSkipped:
		return 2
	case model.StatusPass:
		return 3
	default:
		return 4
	}
}

func sevPriority(s model.Severity) int {
	switch s {
	case model.SevCritical:
		return 0
	case model.SevHigh:
		return 1
	case model.SevWarn:
		return 2
	case model.SevInfo:
		return 3
	default:
		return 4
	}
}

func emptyDash(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "—"
	}
	return trimmed
}
