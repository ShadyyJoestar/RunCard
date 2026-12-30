# Installation

RunCard distributes single, zero-runtime-dependency binaries compiled by GitHub Actions (`.github/workflows/release.yml`) with SHA256 checksums (`checksums.txt`).

## Supported Prebuilt Binaries

| OS | Architecture | Asset Archive / Binary |
| --- | --- | --- |
| Windows | `amd64` | GitHub Releases asset |
| Linux | `amd64`, `arm64` | GitHub Releases asset |
| macOS | `amd64`, `arm64` | GitHub Releases asset |

## Option 1: One-Line Installer Scripts

### Windows (PowerShell)

Downloads the release binary, verifies its SHA256 checksum against `checksums.txt`, and adds it to your User `PATH`:

```powershell
irm [https://raw.githubusercontent.com/ShadyyJoestar/RunCard/main/scripts/install.ps1](https://raw.githubusercontent.com/ShadyyJoestar/RunCard/main/scripts/install.ps1) | iex
```

### Linux / macOS (Bash / sh)

Detects OS/architecture, downloads the matching binary, verifies SHA256, and marks it executable:

```bash
curl -fsSL [https://raw.githubusercontent.com/ShadyyJoestar/RunCard/main/scripts/install.sh](https://raw.githubusercontent.com/ShadyyJoestar/RunCard/main/scripts/install.sh) | sh
```

> **Tip:** Inspect installer scripts directly in [`scripts/`](../scripts) before running them.

## Option 2: Manual Download & SHA256 Verification

1. Download your platform binary and `checksums.txt` from [GitHub Releases](https://github.com/ShadyyJoestar/RunCard/releases).
2. Verify the SHA256 hash before running:

**Windows (PowerShell):**

```powershell
Get-FileHash .\runcard-windows-amd64.exe -Algorithm SHA256
Get-Content .\checksums.txt
```

**Linux:**

```bash
sha256sum -c checksums.txt --ignore-missing
chmod +x runcard-*
```

**macOS:**

```bash
shasum -a 256 -c checksums.txt --ignore-missing
chmod +x runcard-*
```

*(Adjust the filename above to match the exact asset name in your release tag.)*

## Option 3: Build from Source (`go install`)

Requires Go matching `go.mod` (currently **Go 1.27.5**):

```bash
go install [github.com/ShadyyJoestar/RunCard@latest](https://github.com/ShadyyJoestar/RunCard@latest)
```

Or clone and build locally:

```bash
git clone [https://github.com/ShadyyJoestar/RunCard.git](https://github.com/ShadyyJoestar/RunCard.git)
cd RunCard
go build -o runcard .
```

## Windows SmartScreen & macOS Gatekeeper Notes

Because RunCard hackathon binaries are currently **unsigned** (no commercial EV code-signing certificate):

- **Windows SmartScreen:** You may see *"Windows protected your PC"*. Do **not** disable Windows Defender. Verify the SHA256 hash against `checksums.txt` first, then click **More info → Run anyway** (or build from source via `go install`).
- **macOS Gatekeeper:** If a browser-downloaded binary is quarantined after checksum verification, run `xattr -d com.apple.quarantine <path-to-runcard>`.

## Verify Installation & Quickstart

```bash
runcard --version
runcard --help
runcard init
runcard doctor
```

Generate a standalone, offline HTML report:

```bash
runcard doctor --format html --out report.html
```

## Uninstall

Remove the installed `runcard` binary (e.g., from your User bin directory on Windows or `/usr/local/bin` / `~/.local/bin` on Linux/macOS) and remove any project-local `.runcard.yml` if no longer needed.