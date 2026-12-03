# WardScan — 3-Minute Hackathon Demo Script

Target runtime: **2:55–3:05** (crisp, live terminal + browser + live Onyx testnet, zero slides needed).

---

## 0:00 – 0:25 | Hook & Problem Statement
- **Screen**: Open `https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan` in browser.
- **Voiceover**:
  > "Gno.land 1.0 introduces a brand-new capability security model — `cur realm`, `cross(cur)`, `banker.IsCanonical`, and native `gnoweb` Markdown `Render()`. Standard Go linters have zero visibility into Gno threat classes or `Render()` XSS, and off-chain PDF audits go stale the moment a realm is upgraded. Meet **WardScan**: a deterministic Gno 1.0 AST static analyzer, a zero-dependency `wardguard` package, and a live on-chain audit registry bound to canonical source SHA-256 hashes on Onyx testnet."

## 0:25 – 1:05 | Live On-Chain Registry & Dynamic SVG Badges (Onyx `gnoweb`)
- **Screen**: Scroll the live `wardscan` homepage on Onyx, showing the 5 attested realms, CSP-compatible `data:image/svg+xml;base64` grade badges (`A+`, `C`, `F`), and click into **Report #1 (`wardscan`)** and **Report #3 (`wardbench/unsafe_escape`)**.
- **Voiceover**:
  > "Every report you see here is stored immutably on Onyx with the target's exact SHA-256 source digest, auditor address, block height, and severity breakdown. Notice the dynamic SVG badges and risk distribution chart — encoded directly on-chain as base64 SVG data URIs so they render cleanly under Onyx's strict `gnoweb` CSP. Even better, `wardscan` imports our pure `wardguard` library to sanitize all inputs and scores **100 out of 100, Grade A+** on its own audit."

## 1:05 – 1:55 | Live Onyx RPC Scanning (`vm/qfile`) & Interactive Workbench
- **Screen**: Run `./bin/wardscan serve --addr 127.0.0.1:8090` and open `http://127.0.0.1:8090`.
  1. Click **`wardscan (Self-Audit)`** -> live ABCI `vm/qfile` fetch from Onyx -> **100/100 (A+)**, 0 findings.
  2. Click **`wardbench/unsafe_escape`** -> **0/100 (F)** -> flags `WS-001` (`chain/runtime/unsafe`), `WS-004` (unguarded `SendCoins`), `WS-008` (CEI violation).
  3. Switch to the **Source Code** tab to show exact red-highlighted vulnerable lines, then switch to **On-Chain Attestation** to show the ready-to-sign `SubmitReport` command.
  4. Click **`wardbench/open_iface`** -> flags Class 3 unverified `banker.Banker` / `PriceFeed` (`WS-005`), Class 4 missing `cur realm` on state mutation (`WS-006`), and predictable block-height randomness (`WS-009`).
- **Voiceover**:
  > "WardScan ships as a single zero-dependency Go binary. When we click any realm, it queries Onyx RPC over ABCI `vm/qfile`, computes the deterministic canonical SHA-256, and runs 12 AST rules covering Threat Classes 1 through 4, `chain/runtime/unsafe`, CEI violations, `Render()` XSS, and storage DoS — pointing to the exact file, line, CWE, and remediation."

## 1:55 – 2:35 | CLI, SARIF CI Gate & Agentic MCP Integration
- **Screen**: Terminal split pane:
  ```bash
  ./bin/wardscan scan --rpc https://rpc.onyx.testnets.gno.land \
    gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardbench/impersonate
  ./bin/wardscan scan --format sarif contracts/r/wardbench/render_xss | head -n 30
  printf '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n' | ./bin/wardscan mcp
  ```
- **Voiceover**:
  > "For CI pipelines, WardScan outputs SARIF 2.1.0 directly for GitHub Code Scanning with `--fail-on high`. And for AI-assisted Gno development, `wardscan mcp` exposes four standard JSON-RPC 2.0 MCP tools — `wardscan_scan_local`, `wardscan_scan_chain`, `wardscan_explain_rule`, and `wardscan_build_attest_tx` — designed to pair seamlessly with `gnomcp` so an agent can audit a realm, fix findings using `wardguard`, deploy to Onyx, and publish the SHA-256 attestation in one loop."

## 2:35 – 3:00 | Composable On-Chain Verification & Closing
- **Screen**: Terminal query proving on-chain composability:
  ```bash
  gnokey query -remote https://rpc.onyx.testnets.gno.land:443 \
    -data 'gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan.VerifySourceHash("gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan","b6657a65e76dece429ef32a1ce3dce822460fbd3c690e1664274f7fb1a81a898")' \
    vm/qeval
  ```
- **Voiceover**:
  > "Any other realm or frontend can call `VerifySourceHash` or `GetLatestReport` on-chain to verify that deployed bytecode still matches a Grade A+ audit. All tests pass, all six contracts are live on Onyx testnet right now — thank you!"
