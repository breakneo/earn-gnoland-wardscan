package report

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wardscan/wardscan/pkg/analyzer"
	"github.com/wardscan/wardscan/pkg/fetcher"
)

func TestReportFormats(t *testing.T) {
	bundle, err := fetcher.LoadLocal(filepath.Join("..", "..", "contracts", "r", "wardbench", "unsafe_escape"))
	if err != nil {
		t.Fatalf("LoadLocal: %v", err)
	}
	res := analyzer.AnalyzeBundle(bundle)

	text := FormatText(res, false)
	if !strings.Contains(text, "WS-001") || !strings.Contains(text, res.SourceSHA256) {
		t.Fatalf("FormatText missing expected fields: %s", text)
	}

	md := FormatMarkdown(res)
	if !strings.Contains(md, "data:image/svg+xml;base64,") || !strings.Contains(md, "WS-001") {
		t.Fatalf("FormatMarkdown missing badge or WS-001")
	}

	js, err := FormatJSON(res)
	if err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	var parsed analyzer.ScanResult
	if err := json.Unmarshal([]byte(js), &parsed); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if parsed.SourceSHA256 != res.SourceSHA256 {
		t.Fatalf("JSON sha256 mismatch")
	}

	sarifStr, err := FormatSARIF(res)
	if err != nil {
		t.Fatalf("FormatSARIF: %v", err)
	}
	var sarifDoc map[string]any
	if err := json.Unmarshal([]byte(sarifStr), &sarifDoc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarifDoc["version"] != "2.1.0" {
		t.Fatalf("expected SARIF version 2.1.0, got %v", sarifDoc["version"])
	}

	// Default BuildAttestCommand targets Mainnet (gnoland-1).
	mainnetCmd := BuildAttestCommand(res, "", "", "", "")
	if !strings.Contains(mainnetCmd, "SubmitReport") ||
		!strings.Contains(mainnetCmd, res.SourceSHA256) ||
		!strings.Contains(mainnetCmd, `-chainid "gnoland-1"`) ||
		!strings.Contains(mainnetCmd, `-remote "https://rpc.gno.land:443"`) {
		t.Fatalf("unexpected default mainnet attest command: %s", mainnetCmd)
	}

	// Explicit Onyx chainID auto-matches Onyx RPC.
	onyxByChain := BuildAttestCommand(res, DefaultRegistryPath, "onyx-1", "", "wardscan")
	if !strings.Contains(onyxByChain, `-chainid "onyx-1"`) ||
		!strings.Contains(onyxByChain, `-remote "https://rpc.onyx.testnets.gno.land:443"`) {
		t.Fatalf("unexpected onyx chainID attest command: %s", onyxByChain)
	}

	// Explicit Onyx RPC auto-matches onyx-1 chainID.
	onyxByRPC := BuildAttestCommand(res, DefaultRegistryPath, "", "https://rpc.onyx.testnets.gno.land:443", "wardscan")
	if !strings.Contains(onyxByRPC, `-chainid "onyx-1"`) ||
		!strings.Contains(onyxByRPC, `-remote "https://rpc.onyx.testnets.gno.land:443"`) {
		t.Fatalf("unexpected onyx RPC attest command: %s", onyxByRPC)
	}

	// Explicit Mainnet RPC auto-matches gnoland-1 chainID.
	mainnetByRPC := BuildAttestCommand(res, DefaultRegistryPath, "", "https://rpc.gno.land:443", "wardscan")
	if !strings.Contains(mainnetByRPC, `-chainid "gnoland-1"`) ||
		!strings.Contains(mainnetByRPC, `-remote "https://rpc.gno.land:443"`) {
		t.Fatalf("unexpected mainnet RPC attest command: %s", mainnetByRPC)
	}
}
