# Video Demo Script — RunCard (CosmoHacks 2026)

- **Target length:** ~3:45 (concise, brisk pacing)
- **Required competition callout:** Explicitly state and display **`Middle/High School Division`** near the start of the video.

## Pre-Recording Safety Checklist

- [ ] Use **only fake/dummy secrets** (e.g., from `testdata/fixtures/`) — verify zero real `.env` values, tokens, or personal credentials appear on screen or in terminal history.
- [ ] Prepare two redacted snapshots (`laptop-a.json` and `laptop-b.json`) ahead of time so the demo runs smoothly without waiting on networks.
- [ ] Verify release URL, live Web Hub URL, and `checksums.txt` SHA256 output are finalized before recording.
- [ ] Increase terminal font size (16–18 pt) and disable desktop notifications.
- [ ] Confirm `runcard doctor --format html --out report.html` opens cleanly offline.

## Shot-by-Shot Script (~3:45)

| Time | Segment | On-Screen Action | Spoken Script Outline |
| --- | --- | --- | --- |
| **0:00 – 0:25** | **Hook & Division** | Title card showing **RunCard**, CosmoHacks 2026, and **`Middle/High School Division`**. | *"Hi judges! We're the RunCard team competing in the **Middle/High School Division** at CosmoHacks 2026. Ever heard 'it works on my machine' right before a demo?"* |
| **0:25 – 0:55** | **The Problem** | Side-by-side slide or split view: Laptop A works, Laptop B breaks (Node/PHP mismatch, missing `.env` key, leaked dummy API key). | *"Student and hackathon teams lose hours chasing version mismatches, missing PHP extensions, empty `.env` keys, and accidental hardcoded secrets across Windows, Linux, and macOS."* |
| **0:55 – 1:45** | **Doctor & Zero Secret Leak** | Run `runcard doctor` on a broken fixture project (e.g., `testdata/fixtures/...`). Highlight `[PASS]`, `[WARN]`, `[FAIL]`, `[SKIP]`, actionable `Fix:` lines, and masked output (`****` / `[PRIVATE KEY BLOCK]`). | *"One command — `runcard doctor` — auto-detects Node, Python, PHP/Laravel, and Go, runs 37 embedded YAML rules, Shannon entropy checks, and Go AST analysis offline. Notice every secret is automatically masked and real `.env` values are never read or printed."* |
| **1:45 – 2:30** | **Snap & Diff (CLI + Web)** | Run `runcard snap --label laptop-b --out b.json`, then `runcard diff laptop-a.json laptop-b.json`. Switch to the Web Diff Viewer and load `laptop-a.json` vs `laptop-b.json` (100% client-side). | *"Next, export a redacted JSON snapshot with `runcard snap` and compare two laptops using `runcard diff` — or drop both files right into our zero-backend Web Diff Viewer. Everything runs locally in your browser."* |
| **2:30 – 3:05** | **HTML Report → Exit Code `0`** | Run `runcard doctor --format html --out report.html`, open it offline in browser (show filter bar + Copy Fix + print view), then re-run on a clean project returning `Exit Code: 0`. | *"Need a shareable audit? `--format html` emits a single self-contained offline report with filtering and Copy Fix buttons. Once issues are fixed, RunCard returns Exit Code `0` — ready for CI gates with `--strict`."* |
| **3:05 – 3:30** | **Install & Transparency** | Show GitHub Releases (5 binaries + `checksums.txt`), one-line installer snippet, and briefly mention unsigned binary SmartScreen/SHA256 verification. | *"RunCard ships as a lightweight Go binary for Windows, Linux, and macOS with SHA256 verification. Because it's an unsigned student build, we transparently document Windows SmartScreen verification and offer `go install` from source."* |
| **3:30 – 3:45** | **Honest Scope & Close** | End card: GitHub repo URL, Web Hub URL, `Middle/High School Division`. | *"RunCard focuses on fast, deterministic, rule-based checks — it doesn't replace Docker or full CodeQL taint analysis, and it never uploads your code. Try it now via our GitHub repo and Web Hub. Thanks for watching!"* |

## Judge Q&A Prep

- **Why a single Go binary instead of Docker/Node?** Zero runtime dependency, fast startup on 8 GB RAM laptops, easy cross-compilation to 5 OS/arch targets in CI, and stdlib access to `embed`, `go/ast`, and `html/template`.
- **How do you guarantee no secrets leak?** Four layers: key-only `.env` parsing, real `.env` files excluded from scanning, `MaskMatch` + `RedactFindings` scrubbing, and zero-backend client-side Web diffing.
- **How accurate is the security scanner?** Deterministic static rules + entropy + Go AST (including `weak_crypto.go` excluding TOTP/HOTP HMAC-SHA1). Not full interprocedural taint analysis, and we document that limit openly.
- **What's next?** Additional ecosystems (Rust, Java, C#), package manager audits for pnpm/yarn/bun/poetry/uv, SARIF output for GitHub Code Scanning, and Homebrew/Winget/Scoop distribution.