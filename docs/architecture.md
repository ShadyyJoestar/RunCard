# Architecture

RunCard is designed as a lightweight, deterministic, local-first toolkit that runs comfortably on entry-level laptops (e.g., 8 GB RAM) with zero servers or Docker requirements.

## 4-Layer Design

1. **CLI Layer (`cmd/`)**
   Thin Cobra command definitions (`root`, `init`, `check`, `scan`, `snap`, `diff`, `doctor`) handling global flags (`--dir`, `--only`, `--format`, `--strict`, `--rules`, `--out`, `--no-color`, `--version`), format validation, output streams, and exit codes.
2. **Engine Layer (`internal/`)**
   Pure Go packages for configuration loading (`config`), manifest discovery (`discovery`), ecosystem inspection (`adapters`), embedded YAML rules + masking (`rules`), 3-layer security scanning (`scanner`), and snapshot creation/diffing (`snapshot`).
3. **Shared Contract & Redaction Layer (`internal/model/types.go` + `web/src/types/snapshot.ts`)**
   Single `snake_case` JSON Schema `v1.0` shared between CLI and frontend, guarded by `rules.MaskMatch` and defense-in-depth `scanner.RedactFindings`.
4. **Presentation Layer (`internal/report/` + `web/`)**
   Multi-format renderers:
   - **Terminal** (ANSI colors, auto-disabled on pipes, `NO_COLOR`, or `--out`)
   - **JSON** (deterministic, sorted, redacted)
   - **Standalone HTML** (`html/template` embedded single-file report with zero external assets, XSS escaping, search/filter bar, Copy Fix buttons, and print CSS)
   - **Web Hub & Diff Viewer (`web/`)** (React + TypeScript + Vite + Oxlint, 100% client-side, zero backend)

## Directory Structure

RunCard/
├── .github/workflows/        # ci.yml (3-OS Go matrix + Web lint/build) & release.yml (5 binaries + checksums)
├── cmd/                      # Cobra commands: root, init, check, scan, snap, diff, doctor
├── docs/                     # Markdown documentation (this folder)
├── internal/
│   ├── adapters/             # adapter.go, common.go, node.go, python.go, php.go, golang.go, version.go
│   ├── config/               # .runcard.yml loader (KnownFields), defaults, policy thresholds
│   ├── discovery/            # Manifest discovery (maxDepth = 2) & --only filtering
│   ├── e2e/                  # End-to-end CLI smoke tests (cli_test.go)
│   ├── model/                # Shared structs & enums (types.go)
│   ├── report/               # terminal.go, json.go, diff.go, html.go, templates/report.html.tmpl
│   ├── rules/                # types.go, loader.go, engine.go, ignore.go, mask.go
│   ├── scanner/              # scanner.go, secrets.go, ast_go.go, weak_crypto.go, audit.go, redact.go, ignore.go
│   └── snapshot/             # builder.go, diff.go
├── rules/                    # Embedded YAML rules: secrets.yaml, node.yaml, python.yaml, php.yaml (+ embed.go)
├── scripts/                  # install.ps1 (Windows), install.sh (Linux/macOS)
├── testdata/                 # Intentionally broken/leaky fixtures & snapshot samples
├── web/                      # React + TypeScript + Vite + Oxlint Web Hub & Diff Viewer
├── .runcard.yml              # RunCard's own dogfooding config
├── go.mod
├── main.go
└── README.md

## Dependencies & Tech Stack

| Component | Version / Choice | Role |
| --- | --- | --- |
| Go | `1.27.5` | Single-binary CLI runtime & stdlib (`embed`, `go/ast`, `html/template`, `os/exec`, `regexp`). |
| Cobra | `github.com/spf13/cobra v1.10.2` | CLI command & flag routing. |
| YAML v3 | `go.yaml.in/yaml/v3 v3.0.6` | `.runcard.yml` and declarative rule parsing (`KnownFields(true)`). |
| Web Frontend | React + TypeScript + Vite + Oxlint | Zero-backend Web Hub & client-side Snapshot Diff Viewer. |
| CI/CD | GitHub Actions | 3-OS test matrix (`ubuntu-latest`, `windows-latest`, `macos-latest`), Web lint/build, and 5-binary releases + SHA256. |

## CLI Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Success — no findings met the failure threshold (or no strict drift). |
| `1` | Policy failure — finding met `policy.fail_on_severity` (default `"high"`), `--strict` triggered on warnings, or `diff` detected drift per current command contract. |
| `2` | Usage, flag, configuration, or I/O error. |

## Zero Secret Leak Architecture

1. **Key-only `.env` parsing:** Adapters record only `present` / `empty` / `missing` status — raw values are discarded immediately.
2. **Real `.env` files excluded from scanning:** Content scanners never read `.env` (or `.env.*` other than `.env.example`, `.env.sample`, `.env.template`).
3. **Mandatory redaction:** `rules.MaskMatch` and `scanner.RedactFindings` scrub matched values and private key blocks before findings reach terminal, JSON, or HTML outputs.
4. **Zero backend:** Snapshots compared in the Web Diff Viewer are parsed entirely in browser memory and never uploaded to any server.