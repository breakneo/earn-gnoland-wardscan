# WardScan Progress & Verification Checklist

## Milestones
- [x] **M1: Toolchain & Repo Bootstrap** — `go 1.24.3`, `gno v1.8.1`, `gnokey`, `gnodev`, `gnoweb`, `gnomcp`, and `GNOROOT` (`v1.8.1` stdlibs) verified; pure-stdlib Go module and `contracts/gnowork.toml` layout initialized.
- [x] **M2: Reusable Guard Package (`contracts/p/wardguard`)** — Zero-dependency pure Gno package implementing `SanitizeMarkdown`, `SanitizeTableCell`, `EscapeSVGText`, `AssertOriginCall`, `AssertOwner`, `AssertRealmCaller`, `AssertCanonicalBanker`, `AssertMinSent`, `AssertMinCoins`, `CheckMaxLen`, `CheckRange`; 5/5 `gno test` passing (exit code `0`) and live on Onyx (`gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard`).
- [x] **M3: On-Chain Audit Registry & SVG Badge Realm (`contracts/r/wardscan`)** — Immutable SHA-256-bound `SubmitReport`, `DisputeReport`, `VerifySourceHash`, `GetLatestReport`, `Render(path)` explorer with CSP-compatible `data:image/svg+xml;base64,...` badges and risk bar charts; 3/3 `gno test` passing (exit code `0`), self-audit **100/100 (Grade A+)**, live on Onyx (`gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan`).
- [x] **M4: Deterministic AST Static Analyzer (`pkg/analyzer`, `pkg/fetcher`, `pkg/report`, `pkg/mcp`, `pkg/web`, `cmd/wardscan`)** — All 12 deterministic AST rules (`WS-001`..`WS-012`), local + live Onyx ABCI `vm/qfile` loader, text/Markdown/JSON/SARIF 2.1.0/SVG reporters, stdio JSON-RPC 2.0 MCP server (`wardscan mcp`), and embedded web workbench (`wardscan serve`); `go test -v ./...` 100% passing (exit code `0`).
- [x] **M5: 4 Live Vulnerable Benchmark Realms (`contracts/r/wardbench/*`)** — `impersonate`, `unsafe_escape`, `render_xss`, and `open_iface` deployed and enabled on Onyx testnet (`onyx-1`), live-scanned via Onyx RPC, and attested on-chain as Reports `#1`–`#5` (heights `1602372`–`1602376`).
- [x] **M6: End-to-End Verification & Polish** — `go test ./...`, `gno test`, `go build`, local `gnodev` smoke test, live Onyx `curl` HTTP 200 & `vm/qeval` (`ReportCount() == 5`, `VerifySourceHash() == true`) all verified with exit code `0`; English `README.md` and `docs/DEMO_SCRIPT.md` completed.

## Live Onyx Testnet (`onyx-1`) Deployments
- Deployer: `g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa`
- `https://onyx.testnets.gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard`
- `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan` (Report `#1`: 100/100 A+, Tx `efcecc2ddab8168e20d46650db2fa10d0949c86ace88eba0dadf24802073f988`)
- `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/impersonate` (Report `#2`: 0/100 F, Tx `2a76b55d58a6643ea297f0a3f29b7852546f71b1ad7f2a959bb03e0ada13bdf0`)
- `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/unsafe_escape` (Report `#3`: 0/100 F, Tx `83bb1c1533a555aaaacca425e315b9f75145c81436a05dd204197c9c72c65588`)
- `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/render_xss` (Report `#4`: 54/100 C, Tx `f62943b557d03a025d9d50375a41db613611daeb7591445c90f7afc3955d9336`)
- `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/open_iface` (Report `#5`: 0/100 F, Tx `d0850a53bd6a218e9ce1a7ed424dd30813fea62786ed22a406cd14ee8ed12e11`)

## Hard Rules
- Never use `"Gno"` prefix in project/realm/package naming.
- Never hardcode private keys, mnemonics, or secrets; keep test wallet files gitignored.
- No fake mocks: every rule is backed by real Go AST analysis and verified against real Gno code and live `onyx-1` deployments.
- Halt for owner confirmation before any public repo push or DoraHacks submission.
