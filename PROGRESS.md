# WardScan Progress & Verification Checklist

## Milestones
- [x] **M1: Toolchain & Repo Bootstrap** — `go 1.24.3`, `gno v1.8.1`, `gnokey`, `gnodev`, `gnoweb`, `gnomcp`, and `GNOROOT` (`v1.8.1` stdlibs) verified; pure-stdlib Go module and `contracts/gnowork.toml` layout initialized.
- [x] **M2: Reusable Guard Package (`contracts/p/wardguard`)** — Zero-dependency pure Gno package implementing `SanitizeMarkdown`, `SanitizeTableCell`, `EscapeSVGText`, `AssertOriginCall`, `AssertOwner`, `AssertRealmCaller`, `AssertCanonicalBanker`, `AssertMinSent`, `AssertMinCoins`, `CheckMaxLen`, `CheckRange`; 5/5 `gno test` passing (exit code `0`), self-audit **100/100 (A+)**, live on **Gno.land Mainnet (`gnoland-1`)** and Onyx (`onyx-1`).
- [x] **M3: On-Chain Audit Registry & SVG Badge Realm (`contracts/r/wardscan`)** — Immutable SHA-256-bound `SubmitReport`, `DisputeReport`, `VerifySourceHash`, `GetLatestReport`, `Render(path)` explorer with CSP-compatible `data:image/svg+xml;base64,...` badges and risk bar charts; 3/3 `gno test` passing (exit code `0`), self-audit **100/100 (Grade A+)**, live on **Gno.land Mainnet (`gnoland-1`)** and Onyx (`onyx-1`).
- [x] **M4: Deterministic AST Static Analyzer & Dual-Network Tooling (`pkg/analyzer`, `pkg/fetcher`, `pkg/report`, `pkg/mcp`, `pkg/web`, `cmd/wardscan`)** — All 12 deterministic AST rules (`WS-001`..`WS-012`), Mainnet-first dual-network (`--network mainnet|onyx`, custom `--rpc`), local + ABCI `vm/qfile` loader, text/Markdown/JSON/SARIF 2.1.0/SVG reporters, network-matched `SubmitReport` command builder, stdio JSON-RPC 2.0 MCP server (`wardscan mcp` with `network` param), and embedded dual-network web workbench (`wardscan serve`); `go vet ./...` & `go test -v -count=1 ./...` 100% passing (exit code `0`).
- [x] **M5: Live Vulnerable Benchmark Realms (`contracts/r/wardbench/*`)** — All 4 deployed on Onyx (`onyx-1`, Reports `#1`–`#5` at heights `1602372`–`1602376`) and submitted to Gno.land Mainnet (`gnoland-1`, heights `2232076`–`2232089`): `impersonate` & `open_iface` live on Mainnet; `unsafe_escape` & `render_xss` parked `inert` by Mainnet `gpao` safety approver pending manual review.
- [x] **M6: Gno.land Mainnet (`gnoland-1`) Permanent Upgrade & 7 Live On-Chain Attestations** — Same deployer key (`g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa`) deployed `wardguard`, `wardscan`, and `wardbench/*` to `gnoland-1`; live-scanned and attested 7 live Mainnet packages (Reports `#1`–`#7` at heights `2233963`–`2233974`, including real Mainnet realms `r/demo/profile`, `r/demo/defi/grc20factory`, and `r/gnoland/wugnot`); verified `ReportCount() == 7`, `VerifySourceHash() == true`, HTTP `200` + `data:image/svg+xml;base64,` badges on `https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan` and `:report/1`–`:report/7`; remaining Mainnet balance `42.903 GNOT` (`42903000ugnot`, total spend `7.097 GNOT`).

## Live Gno.land Mainnet (`gnoland-1`) Deployments & Attestations
- Deployer: `g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa` (same key as Onyx testnet; remaining balance `42,903,000 ugnot` / `42.903 GNOT`)
- Repository: `https://github.com/breakneo/earn-gnoland-wardscan`

### Deployed Packages
- **LIVE (HTTP 200)** `https://gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard` — Deploy Height `2231830` (enabled `2232859`), Tx `d81136cefbfc8c2ec7dfe22b0578b2be980de8557d004b529c2bd1712756604d`
- **LIVE (HTTP 200)** `https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan` — Deploy Height `2232074` (enabled `2233889`), Tx `c58c0ab09e6b6490fad2238b8a98eeecd997a771fdd0eb1022ddfd01ff798cbd`
- **LIVE (HTTP 200)** `https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/impersonate` — Deploy Height `2232076` (enabled `2233105`), Tx `f47fd506d4d7a7b9b866bf86a1b360652d7ab7a331218754c5d9e963279b465e`
- **LIVE (HTTP 200)** `https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/open_iface` — Deploy Height `2232089` (enabled `2233119`), Tx `f34656bd84a8305f799321330694276f7993b30123372d73ac5ba10252ecf041`
- **Submitted (`inert`, pending manual approver)** `gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/unsafe_escape` — Height `2232082`, Tx `741b94f607931b3da517c88c3ac4aa700c9922e47b60b67c6fecb8f35e66c961`
- **Submitted (`inert`, pending manual approver)** `gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/render_xss` — Height `2232085`, Tx `0cf0e45dba4a33ade76fbc02ebd8c199cc6c932af30baa6ba857768f74fcb223`

### Mainnet `SubmitReport` Attestations (`ReportCount() == 7`)
- Report `#1`: `gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan` (100/100 A+, SHA-256 `dd3446096dcf1d639b00a84656f822020109a93fdb0c5290691a5361fc3307d4`, Height `2233963`, Tx `20bd9ea9a4e2dbd8d9ea4aec4178d52f220b53750489075a3b782e1b4d7c79e0`)
- Report `#2`: `gno.land/p/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardguard` (100/100 A+, SHA-256 `2f552d72c4d815b49ed5e29df8e4800bde37ce47a3277d84c9c59ac329920357`, Height `2233965`, Tx `f4985c67da02c01d681349630615e54f3516943c6a43062b9f6f2a2f812528f1`)
- Report `#3`: `gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/impersonate` (0/100 F, SHA-256 `9585ad79bd7fa1b9df7d6d1582efd6b6c773e1157c402a275bb6d93b60eecb21`, Height `2233967`, Tx `119d941fb2339fc5607fbfdc0511557af1910aeca93a939fd944b9e2e3ba6bfe`)
- Report `#4`: `gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/open_iface` (0/100 F, SHA-256 `9ad9be85178feb34c5440f34e1a55e4ae34bcdefee223be2c9b3b8cb96a1de14`, Height `2233968`, Tx `61bacedacae4d64203f18b5a217b41b2bc0f855781f0081aa9e8b81a65859d98`)
- Report `#5`: `gno.land/r/demo/profile` (79/100 B, SHA-256 `dd1773e09ca894db736099fddf0a56f09456a8563c2a595b8f19b0066c23577c`, Height `2233970`, Tx `14609f00393b329a0218ade7ee15c74982c895aa09df2ce3eccf130c6656ce49`)
- Report `#6`: `gno.land/r/demo/defi/grc20factory` (0/100 F, SHA-256 `f3ea3d4322311d53e92c441db4e161c0b070367ce401975c577fc71caf9be305`, Height `2233972`, Tx `abe37794fb3edcd1461209b5a0639b4b0ebadaf12fdc513f25a7ada897ac5470`)
- Report `#7`: `gno.land/r/gnoland/wugnot` (0/100 F, SHA-256 `5cdb492e4ef8ba8c6d62409ba9bab1ade560b5d5a6f5eeec1cc65c23a807e69a`, Height `2233974`, Tx `8a442721081e520b999fd181abdf8406d142a1e75f710c44b4b93b95774bf6e9`)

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
- Never hardcode or print private keys, mnemonics, or secrets; keep temporary keybases ephemeral and gitignored.
- No fake mocks: every rule is backed by real Go AST analysis and verified against real Gno code and live `gnoland-1` + `onyx-1` deployments.
