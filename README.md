# WardScan

[![Live Rule Explorer](https://img.shields.io/badge/Live_Explorer-wardscan.breakneo.cv-0f3d99?style=flat-square)](https://wardscan.breakneo.cv)
[![Mainnet Live Registry](https://img.shields.io/badge/Gno.land_Mainnet-Live_Registry-10b981?style=flat-square)](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan)
[![Self-Audit](https://img.shields.io/badge/Mainnet_Self--Audit-100%2F100_A%2B-0284c7?style=flat-square)](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/1)
[![Demo Video](https://img.shields.io/badge/Demo-YouTube_3m16s-dc2626?style=flat-square)](https://youtu.be/Evd7LyLc_cQ)
[![CI](https://github.com/breakneo/earn-gnoland-wardscan/actions/workflows/ci.yml/badge.svg)](https://github.com/breakneo/earn-gnoland-wardscan/actions/workflows/ci.yml)
[![Rules](https://img.shields.io/badge/AST_Rules-12_Deterministic-0f172a?style=flat-square)](#12-deterministic-security-rules)

> **Interactive Rule & Audit Explorer**: **[https://wardscan.breakneo.cv](https://wardscan.breakneo.cv)** · **Gno.land Mainnet Registry (`gnoland-1`)**: [gno.land/r/.../wardscan](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan) · **Mainnet Guard Library**: [gno.land/p/.../wardguard](https://gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard) · **3m Demo**: [youtu.be/Evd7LyLc_cQ](https://youtu.be/Evd7LyLc_cQ)

**WardScan** is a zero-dependency Go AST security static analyzer (12 deterministic rules), pure Gno 1.0 guard library, SARIF 2.1.0 CI gate, stdio MCP server, and SHA-256-bound on-chain audit registry — deployed permanently on **Gno.land Mainnet (`gnoland-1`)** with a mirror on **Onyx Testnet (`onyx-1`)**.

---

## Live Deployments & On-Chain Attestations on Gno.land Mainnet (`gnoland-1`)

Deployed on **Gno.land Mainnet (`gnoland-1`, RPC `https://rpc.gno.land:443`)** (`g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa`). Seven live Mainnet packages — including WardScan itself, `wardguard`, vulnerable benchmark realms, and three real Mainnet ecosystem/core realms (`r/demo/profile`, `r/demo/defi/grc20factory`, `r/gnoland/wugnot`) — are live-scanned via Mainnet `vm/qfile` and cryptographically attested on-chain with 8 dynamic SVG security badges:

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

---

## Why WardScan?

Gno.land v1.0 introduces an explicit capability-based security model (`cur realm`, `cross(cur)`, `chain/runtime/unsafe`, `banker.IsCanonical`, and native `gnoweb` Markdown `Render()`). Real-world realms face four distinct failure modes that traditional Go linters miss completely:

1. **Cross-Realm Capability & Identity Bugs (Threat Classes 1–4)**: Leaking live `cur` handles, caching `cur.Previous()`, trusting caller-supplied `address` parameters, accepting spoofable `banker.Banker` / open interfaces, or mutating realm state without a crossing `cur realm` boundary.
2. **Unsafe Runtime & Fund-Flow Traps**: Bypassing origin checks via `chain/runtime/unsafe`, unguarded `SendCoins`, and Checks-Effects-Interactions (CEI) reentrancy hazards.
3. **`Render(path)` Markdown/HTML Injection**: Unsanitized user strings breaking out of `gnoweb` Markdown tables, injecting phishing links, or smuggling HTML/SVG payloads.
4. **Unverifiable Off-Chain Audits**: Static PDF reports drift as soon as code changes; WardScan cryptographically binds every on-chain attestation to the package's canonical **SHA-256** source fingerprint fetched straight from chain state (`vm/qfile`).

---

## Architecture

```text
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

```bash
go build -o bin/wardscan ./cmd/wardscan

# 1. Self-audit live WardScan on Gno.land Mainnet (default --network mainnet) -> 100/100 (Grade A+)
./bin/wardscan scan gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan

# 2. Scan real Mainnet production realms
./bin/wardscan scan gno.land/r/demo/profile
./bin/wardscan scan gno.land/r/demo/defi/grc20factory

# 3. Emit SARIF 2.1.0 for GitHub Code Scanning / CI gating
./bin/wardscan scan --format sarif --fail-on high contracts/r/wardbench/impersonate

# 4. Launch embedded Dual-Network Web Workbench or stdio MCP server
./bin/wardscan serve --addr 127.0.0.1:8090
./bin/wardscan mcp
```

Verify on-chain SHA-256 attestation directly against Mainnet state:
```bash
gnokey query -remote https://rpc.gno.land:443 \
  -data 'gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan.VerifySourceHash("gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan","dd3446096dcf1d639b00a84656f822020109a93fdb0c5290691a5361fc3307d4")' \
  vm/qeval
```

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
go vet ./...
go test -v -count=1 ./...
(cd contracts && gno test -v ./p/wardguard ./r/wardscan)
```

---

<details>
<summary><strong>Onyx Testnet Mirror, Mainnet Paths & Hackathon Attribution</strong></summary>

- **Gno.land Gnome Tavern Hackathon (Core Team Review Finalist)** — [DoraHacks Build #53562](https://dorahacks.io/build/53562)
- **Demo Video (3m16s)**: https://youtu.be/Evd7LyLc_cQ
- **Interactive Rule & Audit Explorer**: https://wardscan.breakneo.cv
- **Mainnet Realm Path**: `gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan` ([Live Mainnet](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan))
- **Mainnet Guard Path**: `gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard` ([Live Mainnet](https://gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard))
- **Onyx Testnet (`onyx-1`) Mirror**: [r/.../wardscan](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan) · [p/.../wardguard](https://onyx.testnets.gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard) · [impersonate](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/impersonate) · [unsafe_escape](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/unsafe_escape) · [render_xss](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/render_xss) · [open_iface](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/open_iface)
- **Submission Docs**: [DoraHacks Submission Pack](docs/DORAHACKS_SUBMISSION.md) · [Demo Script](docs/DEMO_SCRIPT.md) · [Demo Captions (SRT)](docs/wardscan-demo.srt) · [Proof of Work](docs/SUPERTEAM_POW.md)

</details>
