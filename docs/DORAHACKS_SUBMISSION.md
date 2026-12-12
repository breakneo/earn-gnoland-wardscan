Mainnet deployment link: https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan
Mainnet realm or package path: gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan

# WardScan — DoraHacks Submission Pack (Gnome Tavern Hackathon — Core Team Review Finalist)

> Copy-paste ready submission package for **DoraHacks Build #53562** (**Gno.land Gnome Tavern Hackathon**). The top two lines above are formatted verbatim for pasting at the very top of DoraHacks Build #53562 Details.

---

## 1. Project Name
`WardScan`

## 2. Tagline (109 characters — ≤120 chars limit)
`Deterministic Gno 1.0 AST security analyzer, zero-dependency guard library & SHA-256 on-chain audit registry.`

## 3. Links
- **Mainnet Deployment Link (`gnoland-1`)**: `https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan`
- **Mainnet Realm Path (`gnoland-1`)**: `gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan`
- **Mainnet Pure Guard Package (`wardguard`)**: `https://gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard`
- **Public GitHub Repository**: `https://github.com/breakneo/earn-gnoland-wardscan`
- **Onyx Testnet Mirror (`onyx-1`)**: `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan`

---

## 4. Full Project Overview & Why It Matters

### The Problem
Gno.land v1.0 introduces an explicit capability-based smart contract security model (`cur realm`, `cross(cur)`, `banker.IsCanonical`, `chain/runtime/unsafe`, and native `gnoweb` Markdown `Render()`). Traditional Go linters (`golangci-lint`, `go vet`, `gosec`) are blind to Gno's threat model:
1. **Cross-Realm Capability & Identity Bugs (Threat Classes 1–4)**: Leaking live `cur` handles to untrusted hooks, caching `cur.Previous()`, trusting caller-supplied `address` parameters, accepting spoofed `banker.Banker` or open interfaces, and mutating realm state without a crossing `cur realm` boundary.
2. **Unsafe Runtime & Fund-Flow Hazards**: Bypassing origin checks via `chain/runtime/unsafe`, unguarded `SendCoins` / minting calls, and Checks-Effects-Interactions (CEI) reentrancy risks.
3. **`Render(path)` Markdown/HTML Injection**: Unsanitized user strings breaking out of `gnoweb` tables or smuggling HTML/phishing payloads.
4. **Stale Off-Chain PDF Audits**: Static audit reports detach from live code the instant a realm changes.

### What WardScan Delivers
WardScan is an end-to-end, zero-dependency security toolchain built natively for Gno 1.0 across four tightly integrated layers:

- **Technical Quality (40% Weight)**
  - **Zero-Dependency Go 1.24 AST Engine (`pkg/analyzer`)**: Pure Go stdlib (`go/parser`, `go/ast`, `go/token`) with a custom `.gno` preprocessor handling `cur realm` and `cross(cur)` syntax. Enforces **12 deterministic security rules (`WS-001`–`WS-012`)** with exact file/line/column locations, CWE mappings, code snippets, and concrete remediations.
  - **Dual-Network Mainnet-First RPC ABCI Fetcher (`pkg/fetcher`)**: Pulls live package source directly from **Gno.land Mainnet (`https://rpc.gno.land:443`, `gnoland-1`)** or **Onyx Testnet (`https://rpc.onyx.testnets.gno.land:443`, `onyx-1`)** via `vm/qfile` and computes a canonical, deterministic **SHA-256** source fingerprint.
  - **Pure Gno Guard Library (`contracts/p/wardguard`)**: Zero third-party dependencies, zero `chain/runtime/unsafe` imports — ships `SanitizeMarkdown`, `SanitizeTableCell`, `EscapeSVGText`, `AssertOriginCall`, `AssertOwner`, `AssertRealmCaller`, `AssertCanonicalBanker`, `AssertMinSent`, `AssertMinCoins`, `CheckMaxLen`, and `CheckRange`.
  - **Dogfooded On-Chain Registry (`contracts/r/wardscan`)**: Immutable SHA-256-bound audit attestations (`SubmitReport`), bounded community disputes (`DisputeReport`), and composable verification (`VerifySourceHash`, `GetLatestReport`). WardScan imports `wardguard` and passes its own analyzer with **100/100 (Grade A+)**.

- **User Appeal & UX (20% Weight)**
  - **Single-Binary Dual-Network Interactive Web Workbench (`wardscan serve`)**: Zero Node/npm build step; embedded dark-mode UI with a **Mainnet (`gnoland-1`) / Onyx (`onyx-1`) network switcher**, one-click live Mainnet presets (`wardscan`, `wardguard`, `wardbench/*`, `r/demo/profile`, `r/demo/defi/grc20factory`, `r/gnoland/wugnot`), animated score ring, line-highlighted source viewer, dynamic SVG grade badge preview, direct `gno.land` links, and copy-ready network-matched `gnokey` attestation command.
  - **CSP-Safe Native `gnoweb` Visuals**: On-chain `Render(path)` renders a live leaderboard, per-report detail views, SVG risk-distribution bar charts, and `data:image/svg+xml;base64,...` grade badges (`A+`/`A`/`B`/`C`/`F`) that pass `gno.land` `gnoweb`'s strict Content-Security-Policy cleanly.
  - **CI/CD Ready**: Native **SARIF 2.1.0** export and `--fail-on <severity>` exit codes drop straight into GitHub Code Scanning.

- **Creativity & Ecosystem Synergy (20% Weight)**
  - **Cryptographically Verifiable On-Chain Audits**: Any downstream realm or frontend can call `VerifySourceHash(pkgPath, sha256)` on-chain to verify that deployed bytecode matches a Grade A+ audit.
  - **Agentic Security Loop (`wardscan mcp`)**: Built-in stdio JSON-RPC 2.0 MCP server exposing `wardscan_scan_local`, `wardscan_scan_chain`, `wardscan_explain_rule`, and `wardscan_build_attest_tx` (with `network: "mainnet" | "onyx"` support, defaulting to `mainnet`) — purposefully designed to pair with `gnomcp` so AI coding agents can scan, remediate with `wardguard`, deploy, and publish attestations in one closed loop.
  - **Real Production Mainnet Audits + Adversarial Benchmarks**: Audits real Mainnet realms (`r/demo/profile`, `r/demo/defi/grc20factory`, `r/gnoland/wugnot`) alongside reproducible adversarial benchmarks (`contracts/r/wardbench/*`).

- **Documentation & Demo Polish (20% Weight)**
  - Complete technical README, 12-rule CWE matrix, 3-minute 1080p narrated live demo video with synchronized captions (`docs/wardscan-demo.srt`), reproducible recording pipeline (`scripts/record_demo.py`), and passing GitHub Actions CI.

---

## 5. Gno.land Mainnet (`gnoland-1`) Permanent Deployments & 7 Live On-Chain Attestations

Deployer Address (identical across Mainnet & Onyx): `g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa`

### Mainnet Deployed Packages
| # | Contract / Package | Mainnet Status & URL | Deploy Height & Tx Hash |
| --- | --- | --- | --- |
| 1 | **WardGuard Library** | **LIVE (HTTP 200)** · `https://gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard` | Height `2231830` (enabled `2232859`) · Tx `d81136cefbfc8c2ec7dfe22b0578b2be980de8557d004b529c2bd1712756604d` |
| 2 | **WardScan Registry** | **LIVE (HTTP 200)** · `https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan` | Height `2232074` (enabled `2233889`) · Tx `c58c0ab09e6b6490fad2238b8a98eeecd997a771fdd0eb1022ddfd01ff798cbd` |
| 3 | **Bench: `impersonate`** | **LIVE (HTTP 200)** · `https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/impersonate` | Height `2232076` (enabled `2233105`) · Tx `f47fd506d4d7a7b9b866bf86a1b360652d7ab7a331218754c5d9e963279b465e` |
| 4 | **Bench: `open_iface`** | **LIVE (HTTP 200)** · `https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/open_iface` | Height `2232089` (enabled `2233119`) · Tx `f34656bd84a8305f799321330694276f7993b30123372d73ac5ba10252ecf041` |
| 5 | **Bench: `unsafe_escape`** | Submitted (`inert`, pending manual approver — intentionally imports `chain/runtime/unsafe`; live on Onyx) | Height `2232082` · Tx `741b94f607931b3da517c88c3ac4aa700c9922e47b60b67c6fecb8f35e66c961` |
| 6 | **Bench: `render_xss`** | Submitted (`inert`, pending manual approver — intentionally demonstrates raw `Render(path)` XSS; live on Onyx) | Height `2232085` · Tx `0cf0e45dba4a33ade76fbc02ebd8c199cc6c932af30baa6ba857768f74fcb223` |

### 7 Live Mainnet `SubmitReport` Attestations (`ReportCount() == 7`)
| Report | Audited Mainnet Package | Live Scan Score | Mainnet `SubmitReport` Tx Hash (Height) |
| --- | --- | --- | --- |
| **[#1](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/1)** | `gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan` | **100/100 (Grade A+)** · 0 findings | `20bd9ea9a4e2dbd8d9ea4aec4178d52f220b53750489075a3b782e1b4d7c79e0` (`2233963`) |
| **[#2](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/2)** | `gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard` | **100/100 (Grade A+)** · 0 findings | `f4985c67da02c01d681349630615e54f3516943c6a43062b9f6f2a2f812528f1` (`2233965`) |
| **[#3](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/3)** | `gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/impersonate` | **0/100 (Grade F)** · `WS-002, WS-003, WS-005, WS-011, WS-012` | `119d941fb2339fc5607fbfdc0511557af1910aeca93a939fd944b9e2e3ba6bfe` (`2233967`) |
| **[#4](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/4)** | `gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/open_iface` | **0/100 (Grade F)** · `WS-004, WS-005, WS-006, WS-008, WS-009, WS-010, WS-011, WS-012` | `61bacedacae4d64203f18b5a217b41b2bc0f855781f0081aa9e8b81a65859d98` (`2233968`) |
| **[#5](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/5)** | `gno.land/r/demo/profile` (Mainnet Ecosystem) | **79/100 (Grade B)** · `WS-012` | `14609f00393b329a0218ade7ee15c74982c895aa09df2ce3eccf130c6656ce49` (`2233970`) |
| **[#6](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/6)** | `gno.land/r/demo/defi/grc20factory` (Mainnet DeFi) | **0/100 (Grade F)** · `WS-002, WS-003, WS-011, WS-012` | `abe37794fb3edcd1461209b5a0639b4b0ebadaf12fdc513f25a7ada897ac5470` (`2233972`) |
| **[#7](https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/7)** | `gno.land/r/gnoland/wugnot` (Mainnet Core) | **0/100 (Grade F)** · `WS-001, WS-002, WS-012` | `8a442721081e520b999fd181abdf8406d142a1e75f710c44b4b93b95774bf6e9` (`2233974`) |

### Onyx Testnet (`onyx-1`) Mirror Deployments (All 6 Live)
| # | Contract / Package | Live Onyx Testnet URL | Live Scan Score | Attestation Report & Onyx Tx Hash |
| --- | --- | --- | --- | --- |
| 1 | **WardScan Registry** | `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan` | **100/100 (Grade A+)** · 0 findings | [Report #1](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/1) · Tx `efcecc2ddab8168e20d46650db2fa10d0949c86ace88eba0dadf24802073f988` |
| 2 | **WardGuard Library** | `https://onyx.testnets.gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard` | **100/100 (Grade A+)** · 0 findings | Pure guard package (imported by `wardscan`) |
| 3 | **Bench: `impersonate`** | `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/impersonate` | **0/100 (Grade F)** · `WS-002, WS-003, WS-005, WS-011, WS-012` | [Report #2](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/2) · Tx `2a76b55d58a6643ea297f0a3f29b7852546f71b1ad7f2a959bb03e0ada13bdf0` |
| 4 | **Bench: `unsafe_escape`** | `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/unsafe_escape` | **0/100 (Grade F)** · `WS-001, WS-004, WS-008, WS-011, WS-012` | [Report #3](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/3) · Tx `83bb1c1533a555aaaacca425e315b9f75145c81436a05dd204197c9c72c65588` |
| 5 | **Bench: `render_xss`** | `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/render_xss` | **54/100 (Grade C)** · `WS-007, WS-010, WS-011` | [Report #4](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/4) · Tx `f62943b557d03a025d9d50375a41db613611daeb7591445c90f7afc3955d9336` |
| 6 | **Bench: `open_iface`** | `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/open_iface` | **0/100 (Grade F)** · `WS-004, WS-005, WS-006, WS-008, WS-009, WS-010, WS-011, WS-012` | [Report #5](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/5) · Tx `d0850a53bd6a218e9ce1a7ed424dd30813fea62786ed22a406cd14ee8ed12e11` |

---

## 6. 3-Minute Judge Verification Guide (Gno.land Mainnet First)

### Step 1 — Zero-Setup Live Mainnet On-Chain Verification (60 seconds)
Open directly in any browser:
1. **Mainnet Leaderboard & 8 Live SVG Badges**: `https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan`
2. **Self-Audit Report #1 (100/100 A+ + SHA-256)**: `https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/1`
3. **Real Mainnet Ecosystem Report #5 (`r/demo/profile`, 79/100 B)**: `https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/5`
4. **Real Mainnet DeFi Report #6 (`r/demo/defi/grc20factory`, 0/100 F + Risk Chart)**: `https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/6`
5. **Pure Guard Library Source on Mainnet**: `https://gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard`

### Step 2 — Single-Command Live Mainnet RPC Scan & Test Suite (90 seconds)
Requires only Go 1.24 (zero external dependencies):
```bash
git clone https://github.com/breakneo/earn-gnoland-wardscan.git && cd earn-gnoland-wardscan
go vet ./... && go test -count=1 ./... && go build -o bin/wardscan ./cmd/wardscan

# 1. Live self-audit directly over Gno.land Mainnet ABCI vm/qfile -> 100/100 (Grade A+)
./bin/wardscan scan --rpc https://rpc.gno.land:443 \
  gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan

# 2. Live scan of real Mainnet ecosystem & core realms
./bin/wardscan scan gno.land/r/demo/profile
./bin/wardscan scan gno.land/r/gnoland/wugnot

# 3. Verify stdio MCP server tools/list (supports network: mainnet|onyx)
printf '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n' | ./bin/wardscan mcp
```

### Step 3 — Interactive Dual-Network Web Workbench (30 seconds)
```bash
./bin/wardscan serve --addr 127.0.0.1:8090
# Open http://127.0.0.1:8090 — switch between Mainnet (gnoland-1) and Onyx (onyx-1), click any preset, inspect highlighted source & copy SubmitReport tx
```
