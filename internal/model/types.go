package model

type Ecosystem string

const (
	EcoCommon Ecosystem = "common"
	EcoNode   Ecosystem = "node"
	EcoPython Ecosystem = "python"
	EcoPHP    Ecosystem = "php"
	EcoGo     Ecosystem = "go"
)

type FindingCategory string

const (
	CatEnvironment FindingCategory = "environment"
	CatDependency  FindingCategory = "dependency"
	CatConfig      FindingCategory = "config"
	CatSecurity    FindingCategory = "security"
	CatSecret      FindingCategory = "secret"
)

type Severity string

const (
	SevInfo     Severity = "info"
	SevWarn     Severity = "warn"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

type CheckStatus string

const (
	StatusPass    CheckStatus = "pass"
	StatusWarn    CheckStatus = "warn"
	StatusFail    CheckStatus = "fail"
	StatusSkipped CheckStatus = "skipped"
)

type EnvKeyStatus string

const (
	EnvPresent EnvKeyStatus = "present"
	EnvEmpty   EnvKeyStatus = "empty"
	EnvMissing EnvKeyStatus = "missing"
)

type RuntimeInfo struct {
	Tool     string      `json:"tool"`
	Version  string      `json:"version"`
	Required string      `json:"required,omitempty"`
	Status   CheckStatus `json:"status"`
}

type Finding struct {
	ID          string          `json:"id"`
	Category    FindingCategory `json:"category"`
	Ecosystem   Ecosystem       `json:"ecosystem"`
	Severity    Severity        `json:"severity"`
	Status      CheckStatus     `json:"status"`
	Title       string          `json:"title"`
	Message     string          `json:"message"`
	Fix         string          `json:"fix"`
	File        string          `json:"file,omitempty"`
	Line        int             `json:"line,omitempty"`
	MatchMasked string          `json:"match_masked,omitempty"`
	Source      string          `json:"source,omitempty"`
}

type SnapshotSummary struct {
	Pass    int `json:"pass"`
	Warn    int `json:"warn"`
	Fail    int `json:"fail"`
	Skipped int `json:"skipped"`
}

type MachineInfo struct {
	Label string `json:"label"`
	OS    string `json:"os"`
	Arch  string `json:"arch"`
}

type ProjectInfo struct {
	Name       string      `json:"name"`
	Ecosystems []Ecosystem `json:"ecosystems"`
}

type RunCardSnapshot struct {
	SchemaVersion string                  `json:"schema_version"`
	GeneratedAt   string                  `json:"generated_at"`
	ToolVersion   string                  `json:"tool_version"`
	Machine       MachineInfo             `json:"machine"`
	Project       ProjectInfo             `json:"project"`
	Runtimes      map[string]RuntimeInfo  `json:"runtimes"`
	Extensions    map[string][]string     `json:"extensions"`
	EnvKeys       map[string]EnvKeyStatus `json:"env_keys"`
	Findings      []Finding               `json:"findings"`
	Summary       SnapshotSummary         `json:"summary"`
}

type OSDiff struct {
	A string `json:"a"`
	B string `json:"b"`
}

type RuntimeDiff struct {
	Tool      string      `json:"tool"`
	AVersion  string      `json:"a_version,omitempty"`
	BVersion  string      `json:"b_version,omitempty"`
	ARequired string      `json:"a_required,omitempty"`
	BRequired string      `json:"b_required,omitempty"`
	Status    string      `json:"status"`
	AStatus   CheckStatus `json:"a_status,omitempty"`
	BStatus   CheckStatus `json:"b_status,omitempty"`
}

type ExtensionDiff struct {
	Common     []string `json:"common"`
	MissingInB []string `json:"missing_in_b"`
	ExtraInB   []string `json:"extra_in_b"`
}

type EnvKeyDiff struct {
	Key    string       `json:"key"`
	A      EnvKeyStatus `json:"a"`
	B      EnvKeyStatus `json:"b"`
	Change string       `json:"change"`
}

type FindingsDiff struct {
	Added     []Finding `json:"added"`
	Resolved  []Finding `json:"resolved"`
	Unchanged []Finding `json:"unchanged"`
}

type DiffResult struct {
	SchemaVersion  string                   `json:"schema_version"`
	BaselineLabel  string                   `json:"baseline_label"`
	TargetLabel    string                   `json:"target_label"`
	MachineChanged bool                     `json:"machine_changed"`
	OSDiff         OSDiff                   `json:"os_diff"`
	Runtimes       []RuntimeDiff            `json:"runtimes"`
	Extensions     map[string]ExtensionDiff `json:"extensions"`
	EnvKeys        []EnvKeyDiff             `json:"env_keys"`
	Findings       FindingsDiff             `json:"findings"`
}