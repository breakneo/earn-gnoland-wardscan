# WardScan — DoraHacks Submission Pack (Gnome Tavern Hackathon)

> Copy-paste ready submission package for the **Gno.land Gnome Tavern Hackathon** on DoraHacks.
> **Note for owner before final DoraHacks submission**: Upload `/Users/neo/neo/earn-gnoland-wardscan/out/wardscan-demo.mp4` to YouTube (Unlisted) or Loom and paste the public video link into the **Demo Video URL** field below before clicking Submit.

---

## 1. Project Name
`WardScan`

## 2. Tagline (109 characters — ≤120 chars limit)
`Deterministic Gno 1.0 AST security analyzer, zero-dependency guard library & SHA-256 on-chain audit registry.`

## 3. Links
- **Public GitHub Repository**: `https://github.com/breakneo/earn-gnoland-wardscan`
- **Live On-Chain Audit Registry (Onyx Testnet `onyx-1`)**: `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan`
- **Live Pure Guard Package (`wardguard`)**: `https://onyx.testnets.gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard`
- **Demo Video URL**: `[UPLOAD out/wardscan-demo.mp4 TO YOUTUBE UNLISTED / LOOM AND PASTE URL HERE]`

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
  - **Live Onyx RPC ABCI Fetcher (`pkg/fetcher`)**: Pulls live package source straight from `https://rpc.onyx.testnets.gno.land` via `vm/qfile` and computes a canonical, deterministic **SHA-256** source fingerprint.
  - **Pure Gno Guard Library (`contracts/p/wardguard`)**: Zero third-party dependencies, zero `chain/runtime/unsafe` imports — ships `SanitizeMarkdown`, `SanitizeTableCell`, `EscapeSVGText`, `AssertOriginCall`, `AssertOwner`, `AssertRealmCaller`, `AssertCanonicalBanker`, `AssertMinSent`, `AssertMinCoins`, `CheckMaxLen`, and `CheckRange`.
  - **Dogfooded On-Chain Registry (`contracts/r/wardscan`)**: Immutable SHA-256-bound audit attestations (`SubmitReport`), bounded community disputes (`DisputeReport`), and composable verification (`VerifySourceHash`, `GetLatestReport`). WardScan imports `wardguard` and passes its own analyzer with **100/100 (Grade A+)**.

- **User Appeal & UX (20% Weight)**
  - **Single-Binary Interactive Web Workbench (`wardscan serve`)**: Zero Node/npm build step; embedded dark-mode UI with one-click live Onyx presets, animated score ring, line-highlighted source viewer, dynamic SVG grade badge preview, and copy-ready `gnokey` attestation command.
  - **CSP-Safe Native `gnoweb` Visuals**: On-chain `Render(path)` renders a live leaderboard, per-report detail views, SVG risk-distribution bar charts, and `data:image/svg+xml;base64,...` grade badges (`A+`/`A`/`B`/`C`/`F`) that pass Onyx `gnoweb`'s strict Content-Security-Policy cleanly.
  - **CI/CD Ready**: Native **SARIF 2.1.0** export and `--fail-on <severity>` exit codes drop straight into GitHub Code Scanning.

- **Creativity & Ecosystem Synergy (20% Weight)**
  - **Cryptographically Verifiable On-Chain Audits**: Any downstream realm or frontend can call `VerifySourceHash(pkgPath, sha256)` on-chain to verify that deployed bytecode matches a Grade A+ audit.
  - **Agentic Security Loop (`wardscan mcp`)**: Built-in stdio JSON-RPC 2.0 MCP server exposing `wardscan_scan_local`, `wardscan_scan_chain`, `wardscan_explain_rule`, and `wardscan_build_attest_tx` — purposefully designed to pair with `gnomcp` so AI coding agents can scan, remediate with `wardguard`, deploy to Onyx, and publish attestations in one closed loop.
  - **4 Live Vulnerable Benchmark Realms (`contracts/r/wardbench/*`)**: Reproducible, live-deployed adversarial testbeds (`impersonate`, `unsafe_escape`, `render_xss`, `open_iface`) exercising all 12 rules on Onyx testnet.

- **Documentation & Demo Polish (20% Weight)**
  - Complete technical README, 12-rule CWE matrix, 3-minute 1080p narrated live demo video with synchronized captions (`docs/wardscan-demo.srt`), reproducible recording pipeline (`scripts/record_demo.py`), and passing GitHub Actions CI.

---

## 5. All 6 Live Onyx Testnet (`onyx-1`) Deployments & 5 On-Chain Attestation Tx Hashes

Deployer Address: `g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa`

| # | Contract / Package | Live Onyx Testnet URL | Live Scan Score | Attestation Report & Onyx Tx Hash |
| --- | --- | --- | --- | --- |
| 1 | **WardScan Registry** | `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan` | **100/100 (Grade A+)** · 0 findings | [Report #1](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/1) · Tx `efcecc2ddab8168e20d46650db2fa10d0949c86ace88eba0dadf24802073f988` |
| 2 | **WardGuard Library** | `https://onyx.testnets.gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard` | **100/100 (Grade A+)** · 0 findings | Pure guard package (imported by `wardscan`) |
| 3 | **Bench: `impersonate`** | `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/impersonate` | **0/100 (Grade F)** · `WS-002, WS-003, WS-005, WS-011, WS-012` | [Report #2](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/2) · Tx `2a76b55d58a6643ea297f0a3f29b7852546f71b1ad7f2a959bb03e0ada13bdf0` |
| 4 | **Bench: `unsafe_escape`** | `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/unsafe_escape` | **0/100 (Grade F)** · `WS-001, WS-004, WS-008, WS-011, WS-012` | [Report #3](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/3) · Tx `83bb1c1533a555aaaacca425e315b9f75145c81436a05dd204197c9c72c65588` |
| 5 | **Bench: `render_xss`** | `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/render_xss` | **54/100 (Grade C)** · `WS-007, WS-010, WS-011` | [Report #4](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/4) · Tx `f62943b557d03a025d9d50375a41db613611daeb7591445c90f7afc3955d9336` |
| 6 | **Bench: `open_iface`** | `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/open_iface` | **0/100 (Grade F)** · `WS-004, WS-005, WS-006, WS-008, WS-009, WS-010, WS-011, WS-012` | [Report #5](https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/5) · Tx `d0850a53bd6a218e9ce1a7ed424dd30813fea62786ed22a406cd14ee8ed12e11` |

---

## 6. 3-Minute Judge Verification Guide

### Step 1 — Zero-Setup Live On-Chain Verification (60 seconds)
Click straight into the live Onyx testnet realms in any browser:
1. **Leaderboard & Live SVG Badges**: `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan`
2. **Self-Audit Report #1 (100/100 A+ + SHA-256)**: `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/1`
3. **Vulnerable Realm Report #2 (`impersonate`, 0/100 F + Risk Chart)**: `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan:report/2`
4. **Pure Guard Library Source**: `https://onyx.testnets.gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard`

### Step 2 — Single-Command Live Onyx RPC Scan & Test Suite (90 seconds)
Requires only Go 1.24 (zero external dependencies):
```bash
git clone https://github.com/breakneo/earn-gnoland-wardscan.git && cd earn-gnoland-wardscan
go test -count=1 ./... && go build -o bin/wardscan ./cmd/wardscan

# 1. Live self-audit directly over Onyx ABCI vm/qfile -> 100/100 (Grade A+)
./bin/wardscan scan --rpc https://rpc.onyx.testnets.gno.land \
  gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan

# 2. Live scan of a vulnerable Onyx benchmark -> 0/100 (Grade F)
./bin/wardscan scan --rpc https://rpc.onyx.testnets.gno.land \
  gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/unsafe_escape

# 3. Verify stdio MCP server tools/list
printf '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n' | ./bin/wardscan mcp
```

### Step 3 — Optional Interactive Web Workbench (30 seconds)
```bash
./bin/wardscan serve --addr 127.0.0.1:8090
# Open http://127.0.0.1:8090 and click any Onyx preset to inspect highlighted source & SubmitReport tx
```

---

## 7. Demo Video Specifications & Pre-Submit Checklist
- **Local Deliverable**: `/Users/neo/neo/earn-gnoland-wardscan/out/wardscan-demo.mp4`
- **Resolution & Codec**: `1920x1080` (1080p) H.264 (`yuv420p`) + AAC 160k audio
- **Narration Engine**: Google Gemini `gemini-3.8-flash-lite-tts` (natural English voice, normal speaking cadence) + burned-in high-contrast English captions + standalone `docs/wardscan-demo.srt`
- **Pre-Submit Checklist**:
  - [ ] Watch `out/wardscan-demo.mp4` end-to-end and verify audio/video quality
  - [ ] Upload `out/wardscan-demo.mp4` to YouTube (Unlisted) or Loom
  - [ ] Paste the uploaded video URL into the DoraHacks submission form
  - [ ] Verify all 6 Onyx testnet links return HTTP 200 and submit on DoraHacks
