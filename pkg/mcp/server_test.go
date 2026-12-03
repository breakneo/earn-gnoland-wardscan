package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPStdioLifecycleAndTools(t *testing.T) {
	wardscanDir := filepath.Join("..", "..", "contracts", "r", "wardscan")
	vulnDir := filepath.Join("..", "..", "contracts", "r", "wardbench", "impersonate")

	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"wardscan_explain_rule","arguments":{"rule_id":"WS-002"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"wardscan_scan_local","arguments":{"path":` + mustJSON(t, wardscanDir) + `}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"wardscan_build_attest_tx","arguments":{"target":` + mustJSON(t, vulnDir) + `}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"unknown/method"}`,
	}

	in := strings.NewReader(strings.Join(reqs, "\n") + "\n")
	var out bytes.Buffer
	srv := NewServer("", "")
	if err := srv.Serve(context.Background(), in, &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 JSON-RPC responses (notification omitted), got %d:\n%s", len(lines), out.String())
	}

	// Verify tools/list returns 4 tools.
	var listResp map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil {
		t.Fatalf("parse tools/list: %v", err)
	}
	tools := listResp["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 4 {
		t.Fatalf("expected 4 MCP tools, got %d", len(tools))
	}

	// Verify wardscan_scan_local returned Grade A+ (100/100).
	if !strings.Contains(lines[3], "100/100 (Grade A+)") {
		t.Fatalf("expected wardscan self-audit 100/100 A+, got: %s", lines[3])
	}

	// Verify wardscan_build_attest_tx includes SubmitReport command.
	if !strings.Contains(lines[4], "SubmitReport") {
		t.Fatalf("expected SubmitReport in attest tx response: %s", lines[4])
	}

	// Verify unknown method returned JSON-RPC -32601 error.
	if !strings.Contains(lines[5], "-32601") {
		t.Fatalf("expected -32601 error for unknown method: %s", lines[5])
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
