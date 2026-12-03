# WardScan Progress & Verification Checklist

## Milestones
- [ ] **M1: Toolchain & Repo Bootstrap** — `gno`, `gnokey`, `gnodev`, `gnoweb`, `gnomcp` verified; Go module & Gno package layout initialized.
- [ ] **M2: Reusable Guard Package (`contracts/p/wardguard`)** — Sanitization, crossing/EOA guards, 100% passing `gno test`.
- [ ] **M3: On-Chain Audit Registry & SVG Badge Realm (`contracts/r/wardscan`)** — SHA-256 source-bound attestations, `gnoweb` `Render(path)` explorer & CSP-compatible SVG badges, 100% passing `gno test`.
- [ ] **M4: Deterministic AST Static Analyzer (`pkg/analyzer`, `cmd/wardscan`)** — 12+ Gno 1.0 RC0 rules (Class 1a/1b/2/3/4, `chain/runtime/unsafe`, `Render()` injection, `crossing()` / banker guards), local + live Onyx RPC (`vm/qfile`) scanning, CLI + JSON/SARIF/Markdown output + MCP server (`wardscan mcp`) + interactive web/terminal demo.
- [ ] **M5: 4 Live Vulnerable Benchmark Realms (`contracts/r/wardbench/*`)** — Deployed on Onyx testnet (`onyx-1`) alongside `wardguard` and `wardscan`; live scan + on-chain attestation recording verified.
- [ ] **M6: End-to-End Verification & Polish** — All `go test ./...`, `gno test ./...`, local `gnodev` smoke test, live `onyx-1` deployment & `gnoweb` verification passing with exit code 0; demo video script & Superteam Earn PoW material ready.

## Hard Rules
- Never use `"Gno"` prefix in project/realm/package naming.
- Never hardcode private keys, mnemonics, or secrets; keep test wallet files gitignored.
- No fake mocks: every rule must be backed by real AST analysis and verified against real Gno code and live `onyx-1` deployments.
- Dual-track branch policy: feature work on branch/worktree, full tests green + CI green before auto squash-merge; halt for owner confirmation before any public DoraHacks submission.
