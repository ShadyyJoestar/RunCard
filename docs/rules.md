# Security Rules & Inline Suppressions

RunCard combines three deterministic, offline-first scanning layers (plus optional `--audit`):

1. **Built-in Declarative YAML Rules** — embedded directly inside the Go binary via `//go:embed` (no external files required).
2. **Shannon Entropy Secret Detection (`SEC-ENT-001`)** — flags high-entropy tokens above `scanner.entropy_threshold` (default `4.2`). Generic entropy skips `.env.example`, `.env.sample`, and `.env.template`, while curated YAML secret rules still apply.
3. **Go AST Inspection (`SEC-GO-001`..`SEC-GO-005`)** — uses Go's standard `go/ast` package to detect risky patterns in Go code, including weak cryptographic primitives (`internal/scanner/weak_crypto.go`).

## Built-In Rule Inventory

RunCard ships **37 built-in YAML rules** across 4 embedded rule files, plus entropy, Go AST, and opt-in audit checks:

| Source / File | ID Range | Count | Ecosystem | Scope Notes |
| --- | --- | --- | --- | --- |
| `rules/secrets.yaml` | `SEC-SEC-001` – `SEC-SEC-010` | 10 | `common` | Hardcoded secrets, tokens, private keys, JWT literals (`SEC-SEC-009`), and credential assignments (`SEC-SEC-010`). |
| `rules/node.yaml` | `SEC-JS-001` – `SEC-JS-009` | 9 | `node` | Dangerous JavaScript/TypeScript/Node patterns. |
| `rules/python.yaml` | `SEC-PY-001` – `SEC-PY-009` | 9 | `python` | Dangerous Python execution, deserialization, and configuration patterns. |
| `rules/php.yaml` | `SEC-PHP-001` – `SEC-PHP-009` | 9 | `php` | Common PHP and Laravel security risks. |
| Entropy scanner | `SEC-ENT-001` | 1 | `common` | High-entropy secret detection across non-ignored source files. |
| Go AST (`ast_go.go`, `weak_crypto.go`) | `SEC-GO-001` – `SEC-GO-005` | 5 | `go` | AST-based checks. `SEC-GO-005` flags direct weak crypto `New`/`Sum` calls and explicitly excludes `hmac.New(sha1.New, key)` (used for TOTP/HOTP). |
| Opt-in `--audit` | `AUD-*-001` | 4 | `node`, `python`, `php`, `go` | Wraps `npm audit`, `pip-audit`, `composer audit`, and `govulncheck`. |

<!-- TODO before Feature Freeze (13 Jan 2027): Expand each ID range above into per-ID rows directly from rules/*.yaml and internal/scanner/ast_go.go so every rule title, severity, and fix text matches the exact v1.0.0 release. -->

## Zero Secret Leak & Redaction

- Real `.env` files (and `.env.*` other than `.env.example`/`.env.sample`/`.env.template`) are **never content-scanned**.
- Matched secrets pass through `rules.MaskMatch` and defense-in-depth `scanner.RedactFindings`:
  - Private key blocks are replaced with `[PRIVATE KEY BLOCK]`.
  - Passwords, secrets, URL credentials, and URL query tokens are masked with `****`.
  - Short tokens (< 16 characters) become `****`; longer tokens retain at most the first 4 characters followed by `****`.

## Ignoring False Positives (`runcard-ignore`)

Suppress specific rules on the same line or from a pure comment line immediately above:

```js
// runcard-ignore: SEC-JS-001
const legacy = safeWrapper(input);

this.#secret = getSecret(); // runcard-ignore: SEC-SEC-010
```

```python
# runcard-ignore: SEC-PY-001
run_safe_helper()
```

```php
/* runcard-ignore: SEC-PHP-001, SEC-PHP-002 */
```

```html
<!-- runcard-ignore: SEC-SEC-010 -->
```

Notes:
- Directives are parsed **strictly inside real comments** (markers inside quotes, URL `://`, PHP/Rust attributes `#[...]`, and JS/TS private fields like `this.#secret` are ignored).
- To disable rules project-wide, add IDs to `scanner.disable_rules` in `.runcard.yml` or set `enabled: false` in a custom override YAML rule.
- Test files are skipped by default; pass `--include-tests` to scan them.

## Writing Custom YAML Rules

Place custom `.yaml`/`.yml` rule files in a directory and pass `--rules <path>` or configure `scanner.custom_rules_dir` in `.runcard.yml`. Rules use Go's **RE2** regex engine — lookahead (`(?=...)`, `(?!...)`), lookbehind, and backreferences (`\1`) are **not** supported.

### Rule Schema (`internal/rules/types.go`)

| Field | Required | Description |
| --- | --- | --- |
| `id` | Yes | Unique rule ID (matching an existing built-in ID overrides it). |
| `enabled` | No | Set `false` to disable a rule cleanly. |
| `category` | Yes | `environment`, `dependency`, `config`, `security`, or `secret`. |
| `ecosystem` | Yes | `common`, `node`, `python`, `php`, or `go`. |
| `severity` | Yes | `info`, `warn`, `high`, or `critical`. |
| `title` | Yes | Short finding title. |
| `extensions` | Yes | File extensions to scan (e.g., `[".js", ".ts"]`). |
| `pattern` | Yes | RE2 regular expression to match. |
| `exclude_pattern` | No | RE2 expression to suppress false positives on matching lines. |
| `message` | Yes | Explanation of the risk. |
| `fix` | Yes | Recommended remediation step. |
| `mask` | No | Set `true` to redact matched text in reports (`match_masked`). |

### Example Custom Rule

```yaml
version: "1.0"
rules:
  - id: "CUSTOM-JS-001"
    category: "security"
    ecosystem: "node"
    severity: "warn"
    title: "Avoid console.log of request headers"
    extensions: [".js", ".ts", ".jsx", ".tsx"]
    pattern: 'console\.log\([^)]*\.headers'
    exclude_pattern: '(?i)(test|mock|example)'
    message: "Logging HTTP headers can expose authorization tokens or cookies."
    fix: "Log only non-sensitive header names or redact authorization values first."
    mask: false
```

## Honesty Note on Scope

RunCard performs deterministic, rule-based static and AST inspection — it is **not** full interprocedural taint analysis (such as CodeQL) and does not replace dedicated SAST, runtime monitoring, or package managers.