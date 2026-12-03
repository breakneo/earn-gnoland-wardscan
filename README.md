# WardScan

> Deterministic Security Static Analyzer, Reusable Guard Package & On-Chain Audit Registry for Gno.land (v1.0 RC0 / Onyx Testnet).

Built for the **Gno.land Gnome Tavern Hackathon**.

## Architecture

1. **Deterministic Gno 1.0 AST Security Engine (`cmd/wardscan` + `pkg/analyzer`)**
   - Scans local Gno packages/realms or live on-chain deployments directly from Onyx RPC (`vm/qfile` + `vm/qpaths`).
   - Enforces Gno.land's official Threat-Class Taxonomy (Class 1a/1b/2/3/4), `chain/runtime/unsafe`, `Render()` Markdown/HTML injection, `crossing()`/authority boundaries, and unchecked banker/spend guards.
   - Outputs human-readable Markdown, JSON, and SARIF (CI / GitHub Code Scanning ready), plus an MCP Server mode (`wardscan mcp`) complementing `gnomcp`.
2. **Reusable Security Guard Package (`contracts/p/wardguard`)**
   - Zero-dependency pure Gno library providing `Render()` Markdown/HTML sanitizers, strict `crossing()` / `PreviousRealm` / EOA caller assertions, and bounded-input guards.
3. **On-Chain Audit Registry & Dynamic SVG Badge Realm (`contracts/r/wardscan`)**
   - Stores tamper-evident audit attestations bound to the scanned realm's canonical source SHA-256 hash.
   - Renders full audit scorecards, vulnerability breakdowns, and embeddable `data:image/svg+xml` security badges natively in `gnoweb`.
4. **Live Vulnerable Benchmark Realms (`contracts/r/wardbench/*`)**
   - Four intentionally vulnerable reference realms deployed on Onyx testnet covering Class 1–4 & `Render()` injection so judges and users can verify zero-false-negative detection end to end.

## Status

In active development — see [PROGRESS.md](./PROGRESS.md).
