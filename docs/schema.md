# Snapshot & Diff Schema (`v1.0`)

RunCard exports machine-readable JSON snapshots and diffs using a single shared contract:

- **Go source of truth:** `internal/model/types.go`
- **TypeScript mirror:** `web/src/types/snapshot.ts`

All property names strictly use **`snake_case`**. Empty collections serialize as `[]` (never `null`), and file paths are normalized with forward slashes (`/`) for consistent cross-OS diffs.

## Enums

| Type | Valid Values |
| --- | --- |
| `Ecosystem` | `"common"`, `"node"`, `"python"`, `"php"`, `"go"` |
| `FindingCategory` | `"environment"`, `"dependency"`, `"config"`, `"security"`, `"secret"` |
| `Severity` | `"info"`, `"warn"`, `"high"`, `"critical"` |
| `CheckStatus` | `"pass"`, `"warn"`, `"fail"`, `"skipped"` |
| `EnvKeyStatus` | `"present"`, `"empty"`, `"missing"` |
| `Finding.source` | `"adapter"`, `"yaml-rule"`, `"ast"`, `"audit"` |

> **Frontend note:** `EnvKeyStatus` only uses `"present"`, `"empty"`, and `"missing"` (not `"not_listed"`).

## `RunCardSnapshot`

Produced by `runcard snap` (and `runcard check --format json`, `runcard scan --format json`, `runcard doctor --format json`).

| Field | Type | Description |
| --- | --- | --- |
| `schema_version` | `string` | Contract version. Currently `"1.0"`. |
| `generated_at` | `string` | RFC 3339 UTC timestamp when the snapshot was generated. |
| `tool_version` | `string` | RunCard CLI version that produced the snapshot. |
| `machine` | `MachineInfo` | Host identifier (`label`, `os`, `arch`). |
| `project` | `ProjectInfo` | Project `name` and detected `ecosystems[]`. |
| `runtimes` | `Record<string, RuntimeInfo>` | Detected runtimes keyed by tool name (`node`, `python`, `php`, `go`). |
| `extensions` | `Record<string, string[]>` | Loaded runtime extensions (e.g., `php`). |
| `env_keys` | `Record<string, EnvKeyStatus>` | **Key names only** from `.env.example` vs `.env`. Values are never exported. |
| `findings` | `Finding[]` | Sorted list of environment, config, dependency, and redacted security findings. |
| `summary` | `SnapshotSummary` | Aggregate counts: `pass`, `warn`, `fail`, `skipped`. |

### `RuntimeInfo`

| Field | Type | Description |
| --- | --- | --- |
| `tool` | `string` | Tool name (e.g., `"node"`, `"php"`, `"python"`, `"go"`). |
| `version` | `string` | Detected version string (or `"not found"`). |
| `required` | `string?` | Version constraint from project manifest (`engines.node`, `requires-python`, `composer.json`, `go.mod`). |
| `status` | `CheckStatus` | `"pass"`, `"warn"`, `"fail"`, or `"skipped"`. |

### `Finding`

| Field | Type | Description |
| --- | --- | --- |
| `id` | `string` | Stable rule/check ID (e.g., `ENV-PHP-002`, `SEC-SEC-010`, `SEC-GO-005`). |
| `category` | `FindingCategory` | Finding group. |
| `ecosystem` | `Ecosystem` | Target ecosystem. |
| `severity` | `Severity` | Impact level used by `policy.fail_on_severity`. |
| `status` | `CheckStatus` | Outcome status. |
| `title` | `string` | Short human-readable summary. |
| `message` | `string` | Explanation of why this matters. |
| `fix` | `string` | Actionable remediation step. |
| `file` | `string?` | Relative POSIX path when tied to a specific file. |
| `line` | `number?` | 1-based line number when applicable. |
| `match_masked` | `string?` | Redacted match snippet (never contains raw secret values). |
| `source` | `string?` | Emitter (`"adapter"`, `"yaml-rule"`, `"ast"`, or `"audit"`). |

## Example Snapshots (Illustrative)

> Replace with real output from `runcard snap --label laptop-a --out testdata/snapshots/laptop-a.json` if keeping fixture samples synced with the Web Diff Viewer.

### `laptop-a.json`

```json
{
  "schema_version": "1.0",
  "generated_at": "2026-12-30T00:00:00Z",
  "tool_version": "0.1.0-dev",
  "machine": { "label": "laptop-a", "os": "linux", "arch": "amd64" },
  "project": { "name": "campus-portal", "ecosystems": ["node", "go"] },
  "runtimes": {
    "go": { "tool": "go", "version": "1.27.5", "required": ">=1.27", "status": "pass" },
    "node": { "tool": "node", "version": "22.12.0", "required": ">=20.0.0", "status": "pass" }
  },
  "extensions": {},
  "env_keys": { "API_KEY": "present", "APP_ENV": "present" },
  "findings": [
    {
      "id": "ENV-COM-001",
      "category": "environment",
      "ecosystem": "common",
      "severity": "info",
      "status": "pass",
      "title": "Host platform detected: linux/amd64",
      "message": "Recorded OS and architecture for cross-machine snapshot comparisons.",
      "fix": "No action needed.",
      "source": "adapter"
    },
    {
      "id": "ENV-GO-001",
      "category": "environment",
      "ecosystem": "go",
      "severity": "info",
      "status": "pass",
      "title": "Go toolchain detected: 1.27.5",
      "message": "Detected Go matches go.mod directive.",
      "fix": "No action needed.",
      "source": "adapter"
    },
    {
      "id": "ENV-NODE-001",
      "category": "environment",
      "ecosystem": "node",
      "severity": "info",
      "status": "pass",
      "title": "Node.js v22.12.0 satisfies >=20.0.0",
      "message": "Installed Node.js meets package.json engines requirement.",
      "fix": "No action needed.",
      "source": "adapter"
    }
  ],
  "summary": { "pass": 3, "warn": 0, "fail": 0, "skipped": 0 }
}
```

### `laptop-b.json` (excerpt)

```json
{
  "schema_version": "1.0",
  "generated_at": "2026-12-30T00:05:00Z",
  "tool_version": "0.1.0-dev",
  "machine": { "label": "laptop-b", "os": "windows", "arch": "amd64" },
  "project": { "name": "campus-portal", "ecosystems": ["node", "go"] },
  "runtimes": {
    "go": { "tool": "go", "version": "1.27.5", "required": ">=1.27", "status": "pass" },
    "node": { "tool": "node", "version": "18.19.0", "required": ">=20.0.0", "status": "fail" }
  },
  "extensions": {},
  "env_keys": { "API_KEY": "missing", "APP_ENV": "present" },
  "findings": [
    {
      "id": "ENV-COM-001",
      "category": "environment",
      "ecosystem": "common",
      "severity": "info",
      "status": "pass",
      "title": "Host platform detected: windows/amd64",
      "message": "Recorded OS and architecture for cross-machine snapshot comparisons.",
      "fix": "No action needed.",
      "source": "adapter"
    },
    {
      "id": "ENV-NODE-001",
      "category": "environment",
      "ecosystem": "node",
      "severity": "high",
      "status": "fail",
      "title": "Node.js v18.19.0 does not satisfy >=20.0.0",
      "message": "Installed runtime is older than package.json engines.node requirement.",
      "fix": "Upgrade Node.js to >=20.0.0 (e.g., via nvm or winget).",
      "source": "adapter"
    },
    {
      "id": "SEC-SEC-010",
      "category": "secret",
      "ecosystem": "common",
      "severity": "warn",
      "status": "warn",
      "title": "Hardcoded credential or secret assignment detected",
      "message": "Assigning literal secret-like strings directly in code increases accidental exposure risk.",
      "fix": "Read this value from environment variables and keep real values in untracked .env.",
      "file": "src/config.js",
      "line": 12,
      "match_masked": "api_key=z9Q2****",
      "source": "yaml-rule"
    }
  ],
  "summary": { "pass": 1, "warn": 1, "fail": 1, "skipped": 0 }
}
```

## `DiffResult`

Produced by `runcard diff <a.json> <b.json> --format json` and mirrored by the client-side Web Diff Viewer.

| Field | Type | Description |
| --- | --- | --- |
| `schema_version` | `string` | Currently `"1.0"`. |
| `baseline_label` | `string` | `machine.label` from snapshot A. |
| `target_label` | `string` | `machine.label` from snapshot B. |
| `machine_changed` | `boolean` | `true` when OS or architecture differs between A and B. |
| `os_diff` | `{ a: string, b: string }` | Host platform strings compared across both machines. |
| `runtimes` | `RuntimeDiff[]` | Per-tool comparison with `status`: `"match"`, `"mismatch"`, `"only_a"`, or `"only_b"`. |
| `extensions` | `Record<string, ExtensionDiff>` | Loaded extensions partitioned into `common`, `missing_in_b`, and `extra_in_b`. |
| `env_keys` | `EnvKeyDiff[]` | Per-key status transition with `change`: `"same"`, `"regressed"`, or `"improved"`. |
| `findings` | `FindingsDiff` | Partitioned into `added`, `resolved`, and `unchanged` `Finding[]` arrays. |

```json
{
  "schema_version": "1.0",
  "baseline_label": "laptop-a",
  "target_label": "laptop-b",
  "machine_changed": true,
  "os_diff": { "a": "linux/amd64", "b": "windows/amd64" },
  "runtimes": [
    { "tool": "go", "a_version": "1.27.5", "b_version": "1.27.5", "status": "match", "a_status": "pass", "b_status": "pass" },
    { "tool": "node", "a_version": "22.12.0", "b_version": "18.19.0", "status": "mismatch", "a_status": "pass", "b_status": "fail" }
  ],
  "extensions": {},
  "env_keys": [
    { "key": "API_KEY", "a": "present", "b": "missing", "change": "regressed" },
    { "key": "APP_ENV", "a": "present", "b": "present", "change": "same" }
  ],
  "findings": {
    "added": [],
    "resolved": [],
    "unchanged": []
  }
}
```