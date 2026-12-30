export type Ecosystem = "common" | "node" | "python" | "php" | "go";

export type FindingCategory =
  | "environment"
  | "dependency"
  | "config"
  | "security"
  | "secret";

export type Severity = "info" | "warn" | "high" | "critical";

export type CheckStatus = "pass" | "warn" | "fail" | "skipped";

export type EnvKeyStatus = "present" | "empty" | "missing";

export interface RuntimeInfo {
  tool: string;
  version: string;
  required?: string;
  status: CheckStatus;
}

export interface Finding {
  id: string;
  category: FindingCategory;
  ecosystem: Ecosystem;
  severity: Severity;
  status: CheckStatus;
  title: string;
  message: string;
  fix: string;
  file?: string;
  line?: number;
  match_masked?: string;
  source?: "adapter" | "yaml-rule" | "ast" | "audit";
}

export interface SnapshotSummary {
  pass: number;
  warn: number;
  fail: number;
  skipped: number;
}

export interface MachineInfo {
  label: string;
  os: string;
  arch: string;
}

export interface ProjectInfo {
  name: string;
  ecosystems: Ecosystem[];
}

export interface RunCardSnapshot {
  schema_version: string;
  generated_at: string;
  tool_version: string;
  machine: MachineInfo;
  project: ProjectInfo;
  runtimes: Record<string, RuntimeInfo>;
  extensions: Record<string, string[]>;
  env_keys: Record<string, EnvKeyStatus>;
  findings: Finding[];
  summary: SnapshotSummary;
}

export interface OSDiff {
  a: string;
  b: string;
}

export interface RuntimeDiff {
  tool: string;
  a_version?: string;
  b_version?: string;
  a_required?: string;
  b_required?: string;
  status: "match" | "mismatch" | "only_a" | "only_b";
  a_status?: CheckStatus;
  b_status?: CheckStatus;
}

export interface ExtensionDiff {
  common: string[];
  missing_in_b: string[];
  extra_in_b: string[];
}

export interface EnvKeyDiff {
  key: string;
  a: EnvKeyStatus;
  b: EnvKeyStatus;
  change: "same" | "regressed" | "improved";
}

export interface FindingsDiff {
  added: Finding[];
  resolved: Finding[];
  unchanged: Finding[];
}

export interface DiffResult {
  schema_version: string;
  baseline_label: string;
  target_label: string;
  machine_changed: boolean;
  os_diff: OSDiff;
  runtimes: RuntimeDiff[];
  extensions: Record<string, ExtensionDiff>;
  env_keys: EnvKeyDiff[];
  findings: FindingsDiff;
}