# Supported Ecosystems & Checks

RunCard automatically discovers project manifests (up to `maxDepth = 2` from `--dir`) and runs the matching ecosystem adapters. You can restrict adapters using `--only <comma-separated-list>` (valid values: `node`, `python`, `php`, `go`).

## Adapter Overview

| Ecosystem | Detection Triggers | Core Checks |
| --- | --- | --- |
| **Common** (`common`) | Always active | Host OS/arch (`ENV-COM-001`), Git binary availability, `.env` vs `.env.example` **key-only** check (`CFG-COM-001`), `.env` `.gitignore` coverage (`git check-ignore --no-index` with fallback parser), and Git tracking check. |
| **Node.js** (`node`) | `package.json` | `node` runtime version vs `engines.node` (`ENV-NODE-001`), lockfile detection (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`/`bun.lockb`), multiple lockfile warning (`CFG-NODE-001`), and `node_modules/` check with monorepo root hoisting fallback (`DEP-NODE-001`). |
| **Python** (`python`) | `pyproject.toml`, `requirements.txt` (and Python project manifests) | `python` / `python3` / `py -3` detection (guards against the Windows Store `python.exe` stub), `requires-python` version check, virtual environment detection (`.venv`/`venv`), and `.gitignore` rules for `.venv/` and `__pycache__/` (`CFG-PY-001`). |
| **PHP / Laravel** (`php`) | `composer.json`, `artisan` | PHP runtime detection with startup-warning-safe banner parsing, `composer` binary check (`ENV-PHP-003`), required `ext-*` extensions (`ENV-PHP-002`), `vendor/` directory check, and key-only Laravel `.env` hygiene (`APP_KEY`, `APP_DEBUG`). |
| **Go** (`go`) | `go.mod` | `go` toolchain availability (`ENV-GO-001`), installed Go version vs `go.mod` directive, and Go environment inspection (`GOOS`, `GOARCH`, `CGO_ENABLED`). |

## Opt-In Dependency Audits (`--audit`)

Dependency vulnerability audits are **off by default** so `runcard check`, `runcard scan`, and `runcard doctor` run fast and fully offline. Pass `--audit` to enable CLI wrappers:

| Ecosystem | Underlying Tool | Manifest / Lockfile Scope | Current v1.0 Caveat |
| --- | --- | --- | --- |
| Node.js | `npm audit` | `package-lock.json` | `pnpm`, `yarn`, and `bun` lockfiles are not auto-audited yet. |
| Python | `pip-audit` | `requirements.txt` | `poetry.lock` and `uv.lock` are not auto-audited yet. |
| PHP | `composer audit` | `composer.lock` | Requires `composer` in `PATH` and network access. |
| Go | `govulncheck` | `go.mod` | Requires `govulncheck` installed separately. |

If the required external tool is missing, the project lacks the supported lockfile, or execution fails offline, RunCard reports the check as `skipped` rather than crashing.

## Default Ignored Paths

Both discovery and security scanning skip build outputs, dependency folders, and local fixtures by default (overrideable via `ignore_paths` in `.runcard.yml`):

`node_modules`, `vendor`, `.git`, `.venv`, `venv`, `__pycache__`, `dist`, `build`, `.next`, `out`, `.turbo`, `.nuxt`, `.svelte-kit`, `.output`, `.vercel`, `.cache`, `coverage`, `testdata/fixtures`.

## Known Scope Limits & Caveats

- **Version constraints:** Complex or unsupported version expressions (such as hyphen ranges like `18.0.0 - 20.0.0`) are honestly marked `skipped` instead of producing false failures.
- **Tilde (`~`) semantics:** RunCard's shared constraint evaluator currently applies npm-style tilde bounds; verify Composer-specific `~` constraints manually when targeting PHP minors.
- **Static checks only:** Adapters inspect manifests, binaries, and config hygiene without installing packages, modifying `php.ini`, or running project code.

## Adding a New Ecosystem

Every ecosystem implements the `Adapter` interface in `internal/adapters/adapter.go` (`ID()`, `Detect(rootDir)`, `Inspect(ctx, rootDir, cfg)`) and is registered in `Registry()`. Planned roadmap candidates include Rust, Java, and C#.