# RunCard Documentation

Welcome to the documentation for **RunCard**, a local-first CLI and client-side Web Diff Viewer that helps developer teams diagnose environment drift, missing configuration, and common security/secret risks before they break someone else's machine.

## Guide Index

| Document | Description | Best For |
| --- | --- | --- |
| [Installation](installation.md) | One-line installers, GitHub Releases + SHA256 verification, `go install`, and SmartScreen/Gatekeeper notes. | New users & evaluators |
| [Ecosystems](ecosystems.md) | What RunCard checks for Common, Node.js, Python, PHP/Laravel, and Go — plus `--audit` scope and caveats. | Teams & contributors |
| [Security Rules](rules.md) | Built-in YAML rules, Shannon entropy, Go AST checks, `runcard-ignore`, and custom rule authoring. | Developers & rule authors |
| [Snapshot Schema](schema.md) | Complete JSON v1.0 contract for `RunCardSnapshot` and `DiffResult` shared across Go and TypeScript. | CI/CD & frontend contributors |
| [Architecture](architecture.md) | 4-layer architecture, directory layout, dependencies, exit codes, and Zero Secret Leak design. | Contributors & judges |
| [Demo Script](demo-script.md) | Shot-by-shot ~3:45 "Laptop A vs Laptop B" video walkthrough and CosmoHacks 2026 compliance checklist. | Team & judges |

## Quick Links

- [Repository Home](../README.md)
- [GitHub Repository](https://github.com/ShadyyJoestar/RunCard)
- [Releases & Checksums](https://github.com/ShadyyJoestar/RunCard/releases)