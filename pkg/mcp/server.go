// Package mcp implements WardScan's stdio JSON-RPC 2.0 Model Context Protocol
// server exposing four security analysis tools complementing gnomcp.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/wardscan/wardscan/pkg/analyzer"
	"github.com/wardscan/wardscan/pkg/fetcher"
	"github.com/wardscan/wardscan/pkg/report"
)

// Server handles MCP JSON-RPC 2.0 requests over a reader/writer pair.
type Server struct {
	DefaultNetwork  string
	DefaultRPC      string
	DefaultRegistry string
}

// NewServer constructs an MCP Server with sensible Mainnet-first defaults.
func NewServer(defaultRPC, defaultRegistry string) *Server {
	cfg, _ := fetcher.ResolveRPCAndNetwork("", defaultRPC)
	if strings.TrimSpace(defaultRegistry) == "" {
		defaultRegistry = report.DefaultRegistryPath
	}
	return &Server{
		DefaultNetwork:  cfg.Name,
		DefaultRPC:      cfg.RPCURL,
		DefaultRegistry: defaultRegistry,
	}
}

func (s *Server) resolveNetwork(network, rpcURL string) (fetcher.NetworkConfig, error) {
	if strings.TrimSpace(network) == "" && strings.TrimSpace(rpcURL) == "" {
		return fetcher.ResolveRPCAndNetwork(s.DefaultNetwork, s.DefaultRPC)
	}
	return fetcher.ResolveRPCAndNetwork(network, rpcURL)
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Serve runs the newline-delimited JSON-RPC 2.0 stdio loop until EOF.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}
		// Notifications have no ID and receive no response.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		resp := s.HandleRequest(ctx, req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// HandleRequest dispatches a single JSON-RPC request and returns its response.
func (s *Server) HandleRequest(ctx context.Context, req rpcRequest) rpcResponse {
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		resp.Result = map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities": map[string]any{
				"tools": map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{
				"name":    "wardscan",
				"version": analyzer.RulesVersion,
			},
			"instructions": "WardScan deterministic Gno 1.0 AST security static analyzer. Complements gnomcp with local/on-chain audits, rule explanations, and SubmitReport transaction builders.",
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{"tools": toolDefinitions()}
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			resp.Error = &rpcError{Code: -32602, Message: "invalid params: " + err.Error()}
			return resp
		}
		resp.Result = s.callTool(ctx, params.Name, params.Arguments)
	default:
		resp.Error = &rpcError{Code: -32601, Message: "method not found: " + req.Method}
	}
	return resp
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "wardscan_scan_local",
			"description": "Scan a local Gno package or realm directory (or single .gno file) with all 12 deterministic AST rules (WS-001..WS-012) and return score, grade, SHA-256 fingerprint, and findings.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{
						"type":        "string",
						"description": "Local filesystem path to a Gno package/realm directory or .gno file.",
					},
				},
				"required": []string{"path"},
			},
		},
		{
			"name":        "wardscan_scan_chain",
			"description": "Fetch live Gno package/realm source directly from Gno.land Mainnet (gnoland-1) or Onyx Testnet (onyx-1) RPC via ABCI vm/qfile, compute canonical SHA-256, and run all 12 deterministic AST security rules.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pkg_path": map[string]any{
						"type":        "string",
						"description": "On-chain Gno package path (e.g. gno.land/r/...).",
					},
					"network": map[string]any{
						"type":        "string",
						"enum":        []string{fetcher.NetworkMainnet, fetcher.NetworkOnyx},
						"default":     fetcher.NetworkMainnet,
						"description": "Target Gno.land network: mainnet (gnoland-1, default) or onyx (onyx-1).",
					},
					"rpc_url": map[string]any{
						"type":        "string",
						"description": "Optional custom RPC endpoint URL (overrides network preset; defaults to https://rpc.gno.land:443).",
					},
				},
				"required": []string{"pkg_path"},
			},
		},
		{
			"name":        "wardscan_explain_rule",
			"description": "Explain a specific WardScan security rule (WS-001 through WS-012) including threat class, CWE, and remediation, or list all 12 rules when rule_id is omitted.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"rule_id": map[string]any{
						"type":        "string",
						"description": "Optional rule ID such as WS-001. Omit to list all 12 rules.",
					},
				},
			},
		},
		{
			"name":        "wardscan_build_attest_tx",
			"description": "Scan a local or on-chain Gno package and build both the network-matched gnokey maketx call command and structured SubmitReport arguments for gnomcp gno_call.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target": map[string]any{
						"type":        "string",
						"description": "Either a local path or an on-chain gno.land/... package path.",
					},
					"network": map[string]any{
						"type":        "string",
						"enum":        []string{fetcher.NetworkMainnet, fetcher.NetworkOnyx},
						"default":     fetcher.NetworkMainnet,
						"description": "Target Gno.land network: mainnet (gnoland-1, default) or onyx (onyx-1).",
					},
					"rpc_url": map[string]any{
						"type":        "string",
						"description": "Optional custom RPC URL (overrides network preset; defaults to https://rpc.gno.land:443).",
					},
					"registry": map[string]any{
						"type":        "string",
						"description": "Optional WardScan registry realm path.",
					},
					"key": map[string]any{
						"type":        "string",
						"description": "Optional gnokey/agent key name (default: wardscan).",
					},
				},
				"required": []string{"target"},
			},
		},
	}
}

func (s *Server) callTool(ctx context.Context, name string, args map[string]any) map[string]any {
	strArg := func(k string) string {
		if args == nil {
			return ""
		}
		v, _ := args[k].(string)
		return strings.TrimSpace(v)
	}

	switch name {
	case "wardscan_scan_local":
		p := strArg("path")
		if p == "" {
			return toolError("path is required")
		}
		bundle, err := fetcher.LoadLocal(p)
		if err != nil {
			return toolError(err.Error())
		}
		res := analyzer.AnalyzeBundle(bundle)
		return toolJSON(res, report.FormatText(res, false))

	case "wardscan_scan_chain":
		pkgPath := strArg("pkg_path")
		if pkgPath == "" {
			return toolError("pkg_path is required")
		}
		cfg, err := s.resolveNetwork(strArg("network"), strArg("rpc_url"))
		if err != nil {
			return toolError(err.Error())
		}
		bundle, err := fetcher.LoadFromRPC(ctx, cfg.RPCURL, pkgPath)
		if err != nil {
			return toolError(err.Error())
		}
		res := analyzer.AnalyzeBundle(bundle)
		return toolJSON(res, report.FormatText(res, false))

	case "wardscan_explain_rule":
		id := strings.ToUpper(strArg("rule_id"))
		if id == "" {
			rules := analyzer.AllRules()
			var b strings.Builder
			for _, r := range rules {
				fmt.Fprintf(&b, "- %s [%s] (%s): %s\n", r.ID, r.Severity, r.Category, r.Title)
			}
			return toolJSON(map[string]any{"rules": rules}, b.String())
		}
		r, ok := analyzer.LookupRule(id)
		if !ok {
			return toolError("unknown rule_id: " + id)
		}
		text := fmt.Sprintf("%s [%s] %s (%s / %s)\n\nDescription: %s\nRemediation: %s\n",
			r.ID, r.Severity, r.Title, r.Category, r.CWE, r.Description, r.Remediation)
		return toolJSON(r, text)

	case "wardscan_build_attest_tx":
		target := strArg("target")
		if target == "" {
			return toolError("target is required")
		}
		cfg, err := s.resolveNetwork(strArg("network"), strArg("rpc_url"))
		if err != nil {
			return toolError(err.Error())
		}
		registry := strArg("registry")
		if registry == "" {
			registry = s.DefaultRegistry
		}
		keyName := strArg("key")
		if keyName == "" {
			keyName = "wardscan"
		}

		var bundle *fetcher.SourceBundle
		if strings.HasPrefix(target, "gno.land/") ||
			strings.HasPrefix(target, "https://gno.land/") ||
			strings.HasPrefix(target, "https://onyx.testnets.gno.land/") ||
			strings.HasPrefix(target, "/r/") ||
			strings.HasPrefix(target, "/p/") ||
			strings.HasPrefix(target, "r/") ||
			strings.HasPrefix(target, "p/") {
			bundle, err = fetcher.LoadFromRPC(ctx, cfg.RPCURL, target)
		} else {
			bundle, err = fetcher.LoadLocal(target)
		}
		if err != nil {
			return toolError(err.Error())
		}
		res := analyzer.AnalyzeBundle(bundle)
		summary := report.BuildSummaryText(res)
		cmd := report.BuildAttestCommand(res, registry, cfg.ChainID, cfg.RPCURL, keyName)
		payload := map[string]any{
			"network":        cfg.Name,
			"chain_id":       cfg.ChainID,
			"rpc_url":        cfg.RPCURL,
			"web_url":        fetcher.PackageWebURL(cfg, res.PkgPath),
			"registry":       registry,
			"func":           "SubmitReport",
			"args": []string{
				res.PkgPath,
				res.SourceSHA256,
				strconv.Itoa(res.Score),
				strconv.Itoa(res.Summary.Critical),
				strconv.Itoa(res.Summary.High),
				strconv.Itoa(res.Summary.Medium),
				strconv.Itoa(res.Summary.Low),
				summary,
				res.RulesVersion,
			},
			"gnokey_command": cmd,
			"scan_result":    res,
		}
		return toolJSON(payload, cmd)

	default:
		return toolError("unknown tool: " + name)
	}
}

func toolJSON(structured any, text string) map[string]any {
	return map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": text},
		},
		"structuredContent": structured,
	}
}

func toolError(msg string) map[string]any {
	return map[string]any{
		"isError": true,
		"content": []map[string]any{
			{"type": "text", "text": msg},
		},
	}
}
