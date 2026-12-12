# WardScan

> **Deterministic Gno 1.0 Security Static Analyzer, Zero-Dependency Guard Library & On-Chain Audit Registry — Live on Gno.land Mainnet (`gnoland-1`) & Onyx Testnet (`onyx-1`).**

Built for the **Gno.land Gnome Tavern Hackathon** (Core Team Review Finalist).

[![CI](https://github.com/breakneo/earn-gnoland-wardscan/actions/workflows/ci.yml/badge.svg)](https://github.com/breakneo/earn-gnoland-wardscan/actions/workflows/ci.yml)
[![Mainnet Live Registry](https://img.shields.io/badge/Gno.land_Mainnet-Live_Registry-10b981?style=flat-square)](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan)
[![Self-Audit](https://img.shields.io/badge/Mainnet_Self--Audit-100%2F100_A%2B-0284c7?style=flat-square)](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/1)
[![Onyx Testnet](https://img.shields.io/badge/Onyx_Testnet-Live_Mirror-6366f1?style=flat-square)](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan)
[![Rules](https://img.shields.io/badge/AST_Rules-12_Deterministic-0f172a?style=flat-square)](#12-deterministic-security-rules)

- **Mainnet Deployment Link**: [https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan)
- **Mainnet Realm Path**: `gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan`
- **Mainnet Guard Package**: [https://gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard](https://gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard)
- **Onyx Testnet Mirror**: [https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan)
- **Repository**: [https://github.com/breakneo/earn-gnoland-wardscan](https://github.com/breakneo/earn-gnoland-wardscan)
- **Hackathon Docs**: [DoraHacks Submission Pack](docs/DORAHACKS_SUBMISSION.md) · [Demo Script](docs/DEMO_SCRIPT.md) · [Demo Captions (SRT)](docs/wardscan-demo.srt) · [Proof of Work](docs/SUPERTEAM_POW.md)

---

## Live Deployments & On-Chain Attestations on Gno.land Mainnet (`gnoland-1`)

Deployed with the same verified hackathon key (`g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa`) on **Gno.land Mainnet (`gnoland-1`, RPC `https://rpc.gno.land:443`)**. Seven live Mainnet packages — including WardScan itself, `wardguard`, vulnerable benchmark realms, and three real Mainnet ecosystem/core realms (`r/demo/profile`, `r/demo/defi/grc20factory`, `r/gnoland/wugnot`) — are live-scanned via Mainnet `vm/qfile` and cryptographically attested on-chain:

| Report | Target Package / Realm | Live Mainnet URL | Mainnet Scan Score | Mainnet `SubmitReport` Tx Hash |
| --- | --- | --- | --- | --- |
| **[#1](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/1)** | **WardScan Registry** | [r/.../wardscan](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan) | **100/100 (Grade A+)** · 0 findings | `20bd9ea9a4e2dbd8d9ea4aec4178d52f220b53750489075a3b782e1b4d7c79e0` |
| **[#2](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/2)** | **WardGuard Library** | [p/.../wardguard](https://gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard) | **100/100 (Grade A+)** · 0 findings | `f4985c67da02c01d681349630615e54f3516943c6a43062b9f6f2a2f812528f1` |
| **[#3](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/3)** | **Bench: `impersonate`** | [r/.../wardbench/impersonate](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/impersonate) | **0/100 (Grade F)** · `WS-002, WS-003, WS-005, WS-011, WS-012` | `119d941fb2339fc5607fbfdc0511557af1910aeca93a939fd944b9e2e3ba6bfe` |
| **[#4](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/4)** | **Bench: `open_iface`** | [r/.../wardbench/open_iface](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/open_iface) | **0/100 (Grade F)** · `WS-004, WS-005, WS-006, WS-008, WS-009, WS-010, WS-011, WS-012` | `61bacedacae4d64203f18b5a217b41b2bc0f855781f0081aa9e8b81a65859d98` |
| **[#5](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/5)** | **Mainnet Ecosystem: `r/demo/profile`** | [r/demo/profile](https://gno.land/r/demo/profile) | **79/100 (Grade B)** · `WS-012` | `14609f00393b329a0218ade7ee15c74982c895aa09df2ce3eccf130c6656ce49` |
| **[#6](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/6)** | **Mainnet DeFi: `r/demo/defi/grc20factory`** | [r/demo/defi/grc20factory](https://gno.land/r/demo/defi/grc20factory) | **0/100 (Grade F)** · `WS-002, WS-003, WS-011, WS-012` | `abe37794fb3edcd1461209b5a0639b4b0ebadaf12fdc513f25a7ada897ac5470` |
| **[#7](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/7)** | **Mainnet Core: `r/gnoland/wugnot`** | [r/gnoland/wugnot](https://gno.land/r/gnoland/wugnot) | **0/100 (Grade F)** · `WS-001, WS-002, WS-012` | `8a442721081e520b999fd181abdf8406d142a1e75f710c44b4b93b95774bf6e9` |

> **Note on `wardbench/unsafe_escape` & `wardbench/render_xss`**: Both intentionally vulnerable realms were also submitted on Mainnet (`heights 2232082` & `2232085`, Txs `741b94f6...` & `0cf0e45d...`) and remain parked (`inert`) under Mainnet's automated `gpao` safety approver because they intentionally include `chain/runtime/unsafe` + unguarded `SendCoins` drain and raw `Render(path)` XSS. All four adversarial benchmarks are live on Onyx Testnet (`onyx-1`) below, while `r/gnoland/wugnot` demonstrates live `WS-001` (`chain/runtime/unsafe`) detection directly on Mainnet.

### Quick Mainnet Verification (Zero Setup)
```bash
go build -o bin/wardscan ./cmd/wardscan

# 1. Self-audit live WardScan on Gno.land Mainnet (default --network mainnet) -> 100/100 (Grade A+)
./bin/wardscan scan --rpc https://rpc.gno.land:443 \
  gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan

# 2. Scan real Mainnet production realms (default points to Mainnet https://rpc.gno.land:443)
./bin/wardscan scan gno.land/r/demo/profile
./bin/wardscan scan gno.land/r/demo/defi/grc20factory

# 3. Verify on-chain SHA-256 attestation directly against Mainnet state
gnokey query -remote https://rpc.gno.land:443 \
  -data 'gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan.VerifySourceHash("gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan","dd3446096dcf1d639b00a84656f822020109a93fdb0c5290691a5361fc3307d4")' \
  vm/qeval
```

---

## Why WardScan?

Gno.land v1.0 introduces an explicit capability-based security model (`cur realm`, `cross(cur)`, `chain/runtime/unsafe`, `banker.IsCanonical`, and native `gnoweb` Markdown `Render()`). Real-world realms face four distinct failure modes that traditional Go linters miss completely:

1. **Cross-Realm Capability & Identity Bugs (Threat Classes 1–4)**: Leaking live `cur` handles, caching `cur.Previous()`, trusting caller-supplied `address` parameters, accepting spoofable `banker.Banker` / open interfaces, or mutating realm state without a crossing `cur realm` boundary.
2. **Unsafe Runtime & Fund-Flow Traps**: Bypassing origin checks via `chain/runtime/unsafe`, unguarded `SendCoins`, and Checks-Effects-Interactions (CEI) reentrancy hazards.
3. **`Render(path)` Markdown/HTML Injection**: Unsanitized user strings breaking out of `gnoweb` Markdown tables, injecting phishing links, or smuggling HTML/SVG payloads.
4. **Unverifiable Off-Chain Audits**: Static PDF reports drift as soon as code changes; WardScan cryptographically binds every on-chain attestation to the package's canonical **SHA-256** source fingerprint fetched straight from chain state (`vm/qfile`).

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│                       WardScan Go Binary (Zero External Deps)        │
│  ┌──────────────┐  ┌──────────────────┐  ┌────────────────────────┐ │
│  │ pkg/fetcher  │─▶│   pkg/analyzer   │─▶│       pkg/report       │ │
│  │ Local + Dual │  │ Go AST Engine    │  │ Text · Markdown · JSON │ │
│  │ Mainnet/Onyx │  │ 12 Rules WS-001..│  │ SARIF 2.1.0 · SVG      │ │
│  │ ABCI vm/qfile│  │ .gno Preprocessor│  │ SubmitReport Builder   │ │
│  └──────────────┘  └──────────────────┘  └────────────────────────┘ │
│         │                    │                        │              │
│   wardscan scan        wardscan serve           wardscan mcp         │
│   (CLI / CI Gate)    (Dual-Network Web UI)  (Stdio JSON-RPC 2.0 MCP) │
└─────────┼────────────────────┼────────────────────────┼──────────────┘
          │                    ▼                        │
          │  Gno.land Mainnet (gnoland-1) & Onyx (onyx-1)
          │  ┌──────────────────────────────────────────▼────────────┐
          └─▶│ r/.../wardscan  (On-Chain Audit Registry + SVG Badges)│
             │   └── imports p/.../wardguard (Pure Security Guards)  │
             │ r/.../wardbench/{impersonate,open_iface,              │
             │                  unsafe_escape,render_xss}            │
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

### 3. Deterministic Go AST Analyzer, Dual-Network CLI, Web Workbench & MCP Server
Zero external Go dependencies (pure Go 1.24 stdlib `go/parser` + `go/ast` + `go/token`). Defaults to **Gno.land Mainnet (`gnoland-1`, `https://rpc.gno.land:443`)** with `--network onyx` (`onyx-1`, `https://rpc.onyx.testnets.gno.land:443`) and custom `--rpc` overrides everywhere.

---

## Quickstart

### Build
```bash
go build -o bin/wardscan ./cmd/wardscan
```

### 1. Scan Any Live Realm on Mainnet or Onyx (`vm/qfile`)
```bash
# Default targets Gno.land Mainnet (gnoland-1, https://rpc.gno.land:443)
./bin/wardscan scan gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan

# Switch to Onyx Testnet (onyx-1) with --network onyx
./bin/wardscan scan --network onyx \
  gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/unsafe_escape

# Generate a network-matched SubmitReport command (Mainnet by default, or --network onyx)
./bin/wardscan attest gno.land/r/demo/profile
./bin/wardscan attest --network onyx gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan

# Emit SARIF 2.1.0 for GitHub Code Scanning / CI gating
./bin/wardscan scan --format sarif --fail-on high contracts/r/wardbench/impersonate
```

### 2. Launch the Interactive Dual-Network Web Workbench
```bash
./bin/wardscan serve --addr 127.0.0.1:8090
```
Open `http://127.0.0.1:8090` to toggle between **Mainnet (`gnoland-1`)** and **Onyx Testnet (`onyx-1`)**, click live presets (`wardscan`, `wardguard`, `wardbench/*`, `r/demo/profile`, `r/demo/defi/grc20factory`, `r/gnoland/wugnot`), inspect line-highlighted source findings, open contracts directly on `gno.land` / `onyx.testnets.gno.land`, preview dynamic SVG badges, and copy the network-matched `SubmitReport` command.

### 3. Run as an MCP Server (Complementary to `gnomcp`)
```bash
./bin/wardscan mcp
```
Exposes four stdio JSON-RPC 2.0 tools (supporting `network: "mainnet" | "onyx"`, defaulting to `"mainnet"`):
- `wardscan_scan_local` — scan local package/realm directories
- `wardscan_scan_chain` — live Mainnet/Onyx RPC `vm/qfile` scan + canonical SHA-256
- `wardscan_explain_rule` — detailed threat class, CWE & remediation for `WS-001`..`WS-012`
- `wardscan_build_attest_tx` — generate structured `SubmitReport` args & network-matched `gnokey` command

---

## Onyx Testnet (`onyx-1`) Mirror Deployments

All six Gno packages/realms also remain live on Onyx Testnet (`onyx-1`, RPC `https://rpc.onyx.testnets.gno.land:443`):

| Component | Live Onyx URL | Live Scan Result | Report |
| --- | --- | --- | --- |
| **WardScan Registry** | [r/.../wardscan](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan) | **100/100 (Grade A+)** · 0 findings | [Report #1](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/1) |
| **WardGuard Library** | [p/.../wardguard](https://onyx.testnets.gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard) | **100/100 (Grade A+)** · 0 findings | Pure guard pkg |
| **Bench: `impersonate`** | [r/.../wardbench/impersonate](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/impersonate) | **0/100 (Grade F)** · `WS-002, WS-003, WS-005, WS-011, WS-012` | [Report #2](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/2) |
| **Bench: `unsafe_escape`** | [r/.../wardbench/unsafe_escape](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/unsafe_escape) | **0/100 (Grade F)** · `WS-001, WS-004, WS-008, WS-011, WS-012` | [Report #3](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/3) |
| **Bench: `render_xss`** | [r/.../wardbench/render_xss](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/render_xss) | **54/100 (Grade C)** · `WS-007, WS-010, WS-011` | [Report #4](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/4) |
| **Bench: `open_iface`** | [r/.../wardbench/open_iface](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/open_iface) | **0/100 (Grade F)** · `WS-004, WS-005, WS-006, WS-008, WS-009, WS-010, WS-011, WS-012` | [Report #5](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/5) |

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
# Go vet, unit & integration tests (all 6 packages)
go vet ./...
go test -v -count=1 ./...

# Pure Gno contract tests (requires GNOROOT pointing to Gno v1.8.1 stdlibs)
(cd contracts && gno test -v ./p/wardguard ./r/wardscan)
```

See [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) for a 3-minute end-to-end hackathon walkthrough script.
