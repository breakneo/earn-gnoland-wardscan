# WardScan

> **Deterministic Gno 1.0 Security Static Analyzer, Zero-Dependency Guard Library & On-Chain Audit Registry for Gno.land (Onyx Testnet `onyx-1`).**

Built for the **Gno.land Gnome Tavern Hackathon**.

[![CI](https://github.com/breakneo/earn-gnoland-wardscan/actions/workflows/ci.yml/badge.svg)](https://github.com/breakneo/earn-gnoland-wardscan/actions/workflows/ci.yml)
[![WardScan Live Registry](https://img.shields.io/badge/Onyx_Testnet-Live_Registry-0284c7?style=flat-square)](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan)
[![Self-Audit](https://img.shields.io/badge/Self--Audit-100%2F100_A%2B-10b981?style=flat-square)](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/1)
[![Rules](https://img.shields.io/badge/AST_Rules-12_Deterministic-0f172a?style=flat-square)](#12-deterministic-security-rules)

- **Repository**: [github.com/breakneo/earn-gnoland-wardscan](https://github.com/breakneo/earn-gnoland-wardscan)
- **Live Registry**: [onyx.testnets.gno.land/r/.../wardscan](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan)
- **Hackathon Docs**: [DoraHacks Submission Pack](docs/DORAHACKS_SUBMISSION.md) · [Demo Script](docs/DEMO_SCRIPT.md) · [Demo Captions (SRT)](docs/wardscan-demo.srt) · [Proof of Work](docs/SUPERTEAM_POW.md)

---

## Why WardScan?

Gno.land v1.0 introduces an explicit capability-based security model (`cur realm`, `cross(cur)`, `chain/runtime/unsafe`, `banker.IsCanonical`, and native `gnoweb` Markdown `Render()`). Real-world realms face four distinct failure modes that traditional Go linters miss completely:

1. **Cross-Realm Capability & Identity Bugs (Threat Classes 1–4)**: Leaking live `cur` handles, caching `cur.Previous()`, trusting caller-supplied `address` parameters, accepting spoofable `banker.Banker` / open interfaces, or mutating realm state without a crossing `cur realm` boundary.
2. **Unsafe Runtime & Fund-Flow Traps**: Bypassing origin checks via `chain/runtime/unsafe`, unguarded `SendCoins`, and Checks-Effects-Interactions (CEI) reentrancy hazards.
3. **`Render(path)` Markdown/HTML Injection**: Unsanitized user strings breaking out of `gnoweb` Markdown tables, injecting phishing links, or smuggling HTML/SVG payloads.
4. **Unverifiable Off-Chain Audits**: Static PDF reports drift as soon as code changes; WardScan cryptographically binds every on-chain attestation to the package's canonical **SHA-256** source fingerprint fetched straight from chain state (`vm/qfile`).

---

## Live Deployments on Onyx Testnet (`onyx-1`)

All six Gno packages/realms are deployed, enabled, live-scanned over Onyx RPC (`https://rpc.onyx.testnets.gno.land`), and attested on-chain:

| Component | Live Onyx URL | Live Scan Result | Report |
| --- | --- | --- | --- |
| **WardScan Registry** | [r/.../wardscan](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan) | **100/100 (Grade A+)** · 0 findings | [Report #1](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/1) |
| **WardGuard Library** | [p/.../wardguard](https://onyx.testnets.gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard) | **100/100 (Grade A+)** · 0 findings | Pure guard pkg |
| **Bench: `impersonate`** | [r/.../wardbench/impersonate](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/impersonate) | **0/100 (Grade F)** · `WS-002, WS-003, WS-005, WS-011, WS-012` | [Report #2](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/2) |
| **Bench: `unsafe_escape`** | [r/.../wardbench/unsafe_escape](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/unsafe_escape) | **0/100 (Grade F)** · `WS-001, WS-004, WS-008, WS-011, WS-012` | [Report #3](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/3) |
| **Bench: `render_xss`** | [r/.../wardbench/render_xss](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/render_xss) | **54/100 (Grade C)** · `WS-007, WS-010, WS-011` | [Report #4](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/4) |
| **Bench: `open_iface`** | [r/.../wardbench/open_iface](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/open_iface) | **0/100 (Grade F)** · `WS-004, WS-005, WS-006, WS-008, WS-009, WS-010, WS-011, WS-012` | [Report #5](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/5) |

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│                       WardScan Go Binary (Zero External Deps)        │
│  ┌──────────────┐  ┌──────────────────┐  ┌────────────────────────┐ │
│  │ pkg/fetcher  │─▶│   pkg/analyzer   │─▶│       pkg/report       │ │
│  │ Local + Onyx │  │ Go AST Engine    │  │ Text · Markdown · JSON │ │
│  │ ABCI vm/qfile│  │ 12 Rules WS-001..│  │ SARIF 2.1.0 · SVG      │ │
│  │ SHA-256 Hash │  │ .gno Preprocessor│  │ SubmitReport Builder   │ │
│  └──────────────┘  └──────────────────┘  └────────────────────────┘ │
│         │                    │                        │              │
│   wardscan scan        wardscan serve           wardscan mcp         │
│   (CLI / CI Gate)    (Embedded Web UI)     (Stdio JSON-RPC 2.0 MCP)  │
└─────────┼────────────────────┼────────────────────────┼──────────────┘
          │                    ▼                        │
          │        Onyx Testnet (onyx-1)                │
          │  ┌──────────────────────────────────────────▼────────────┐
          └─▶│ r/.../wardscan  (On-Chain Audit Registry + SVG Badges)│
             │   └── imports p/.../wardguard (Pure Security Guards)  │
             │ r/.../wardbench/{impersonate,unsafe_escape,           │
             │                  render_xss,open_iface}               │
             └───────────────────────────────────────────────────────┘
```

### 1. Reusable Guard Package (`contracts/p/wardguard`)
Pure Gno 1.0 library with **zero third-party dependencies** and **zero `chain/runtime/unsafe` imports**:
- **Output Sanitization**: `SanitizeMarkdown`, `SanitizeTableCell`, `EscapeSVGText`
- **Caller Identity Guards**: `AssertOriginCall`, `AssertOwner`, `AssertRealmCaller` (accepts read-only `CallerInfo` satisfied by `cur.Previous()` — never receives live `cur` spending authority)
- **Banker & Bounds Guards**: `AssertCanonicalBanker` (`banker.IsCanonical`), `AssertMinSent`, `AssertMinCoins`, `CheckMaxLen`, `CheckRange`

### 2. On-Chain Audit Registry & SVG Badge Realm (`contracts/r/wardscan`)
- `SubmitReport(cur realm, targetPkgPath, sourceSHA256, score, critical, high, medium, low, summary, rulesVersion) uint64`: immutable SHA-256-bound attestation with multi-version history per package
- `DisputeReport(cur realm, reportID, reason)`: bounded community dispute mechanism
- `VerifySourceHash(targetPkgPath, sourceSHA256) bool` & `GetLatestReport(targetPkgPath) string`: composable on-chain verification
- `Render(path)`: native `gnoweb` leaderboard, per-report detail pages, risk-distribution SVG bar charts, and CSP-compatible `data:image/svg+xml;base64,...` grade badges (`A+` / `A` / `B` / `C` / `F`)
- **Dogfooded**: imports `wardguard` and scores **100/100 (Grade A+)** under its own analyzer

### 3. Deterministic Go AST Analyzer, CLI, Web Workbench & MCP Server
Zero external Go dependencies (pure Go 1.24 stdlib `go/parser` + `go/ast` + `go/token`).

---

## Quickstart

### Build
```bash
go build -o bin/wardscan ./cmd/wardscan
```

### 1. Scan Any Live Realm Directly from Onyx RPC (`vm/qfile`)
```bash
# Self-audit live WardScan on Onyx -> 100/100 (Grade A+)
./bin/wardscan scan --rpc https://rpc.onyx.testnets.gno.land \
  gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan

# Scan live vulnerable benchmark realms
./bin/wardscan scan --rpc https://rpc.onyx.testnets.gno.land \
  gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/unsafe_escape

# Emit SARIF 2.1.0 for GitHub Code Scanning / CI gating
./bin/wardscan scan --format sarif --fail-on high contracts/r/wardbench/impersonate
```

### 2. Launch the Interactive Single-Binary Web Workbench
```bash
./bin/wardscan serve --addr 127.0.0.1:8090
```
Open `http://127.0.0.1:8090` to click any live Onyx preset (or enter any custom `gno.land/r/...` path), inspect line-highlighted source findings, preview dynamic SVG badges, and copy the ready-to-broadcast `SubmitReport` command.

### 3. Run as an MCP Server (Complementary to `gnomcp`)
```bash
./bin/wardscan mcp
```
Exposes four stdio JSON-RPC 2.0 tools:
- `wardscan_scan_local` — scan local package/realm directories
- `wardscan_scan_chain` — live Onyx RPC `vm/qfile` scan + canonical SHA-256
- `wardscan_explain_rule` — detailed threat class, CWE & remediation for `WS-001`..`WS-012`
- `wardscan_build_attest_tx` — generate structured `SubmitReport` args for `gnomcp` `gno_call` and `gnokey`

---

## 12 Deterministic Security Rules

| Rule | Severity | Category | CWE | Detects |
| --- | --- | --- | --- | --- |
| `WS-001` | **CRITICAL** | Unsafe Runtime | CWE-287 | Forbidden `chain/runtime/unsafe` stack-walking import |
| `WS-002` | **CRITICAL** | Threat Class 1a/1b | CWE-269 | Live `cur` realm leakage to untrusted calls or caching `cur.Previous()` / `RealmSend` banker |
| `WS-003` | **CRITICAL** | Threat Class 2 | CWE-290 | Exported mutating realm function trusting explicit `caller`/`sender`/`owner` `address` param |
| `WS-004` | **CRITICAL** | Banker Authorization | CWE-862 | `SendCoins` / `IssueCoin` / `RemoveCoin` without caller authorization |
| `WS-005` | **HIGH** | Threat Class 3 | CWE-470 | Open interface (`banker.Banker` without `IsCanonical`, custom interfaces, callbacks) in realm mutator |
| `WS-006` | **HIGH** | Threat Class 4 | CWE-285 | Exported state-mutating realm function missing crossing `cur realm` first parameter |
| `WS-007` | **HIGH** | Render XSS | CWE-79 | Unsanitized `path` or user-controlled strings interpolated into `Render()` Markdown/HTML |
| `WS-008` | **HIGH** | Banker & CEI | CWE-841 | External `SendCoins` executed before internal state update (CEI violation) |
| `WS-009` | **MEDIUM** | Weak PRNG | CWE-330 | `runtime.ChainHeight()` or `time.Now()` used for predictable randomness / modulo selection |
| `WS-010` | **MEDIUM** | Storage DoS | CWE-400 | Unbounded strings/slices written to persistent realm storage without length/cap guard |
| `WS-011` | **MEDIUM** | Input & Error Hygiene | CWE-20 | Sensitive data in `panic(...)` or missing positive-amount guard on fund/balance transfers |
| `WS-012` | **LOW** | Code Hygiene | CWE-798 | Missing doc comment on exported entrypoint or hardcoded bech32 `address("g1...")` literal |

---

## Running All Tests

```bash
# Go analyzer, fetcher, report, MCP, and Web tests
go test -v ./...

# Pure Gno contract tests (requires GNOROOT pointing to Gno v1.8.1 stdlibs)
(cd contracts && gno test -v ./p/wardguard ./r/wardscan)
```

See [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) for a 3-minute end-to-end hackathon walkthrough script.
