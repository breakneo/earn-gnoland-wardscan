// Command wardscan runs WardScan's deterministic Gno 1.0 security static
// analyzer CLI, interactive web workbench, and stdio MCP server.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/wardscan/wardscan/pkg/analyzer"
	"github.com/wardscan/wardscan/pkg/fetcher"
	"github.com/wardscan/wardscan/pkg/mcp"
	"github.com/wardscan/wardscan/pkg/report"
	"github.com/wardscan/wardscan/pkg/web"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "scan":
		err = runScan(args)
	case "serve":
		err = runServe(args)
	case "mcp":
		err = runMCP(args)
	case "rules":
		err = runRules(args)
	case "attest":
		err = runAttest(args)
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "wardscan: unknown subcommand %q\n\n", sub)
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "wardscan %s: %v\n", sub, err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`WardScan — Deterministic Security Static Analyzer for Gno.land (v1.0)

Usage:
  wardscan scan   [flags] <local-path | gno.land/r/...>   Scan local or live on-chain Gno code
  wardscan serve  [flags]                                  Launch embedded interactive web workbench
  wardscan mcp    [flags]                                  Run stdio JSON-RPC 2.0 MCP server
  wardscan rules  [--json]                                 List all 12 deterministic security rules
  wardscan attest [flags] <local-path | gno.land/r/...>    Scan & emit SubmitReport attestation command

Networks:
  --network mainnet   Gno.land Mainnet (gnoland-1, https://rpc.gno.land:443) [default]
  --network onyx      Onyx Testnet (onyx-1, https://rpc.onyx.testnets.gno.land:443)`)
}

func resolveTargetNetwork(target, network, rpcURL string) (fetcher.NetworkConfig, error) {
	if strings.TrimSpace(network) == "" && strings.TrimSpace(rpcURL) == "" {
		if strings.HasPrefix(strings.TrimSpace(target), "https://onyx.testnets.gno.land/") {
			return fetcher.ResolveNetwork(fetcher.NetworkOnyx)
		}
	}
	return fetcher.ResolveRPCAndNetwork(network, rpcURL)
}

func runScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	network := fs.String("network", "", "Target Gno.land network: mainnet (default, gnoland-1) or onyx (onyx-1)")
	rpcURL := fs.String("rpc", "", "Custom Gno.land RPC endpoint (overrides --network preset; default: https://rpc.gno.land:443)")
	format := fs.String("format", "text", "Output format: text, markdown, json, sarif")
	failOn := fs.String("fail-on", "none", "Exit non-zero when findings at or above severity exist: critical, high, medium, low, none")
	noColor := fs.Bool("no-color", false, "Disable ANSI color in text output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("expected exactly 1 target (local path or gno.land/... package path)")
	}
	target := fs.Arg(0)

	bundle, err := loadBundle(target, *network, *rpcURL)
	if err != nil {
		return err
	}
	res := analyzer.AnalyzeBundle(bundle)

	var out string
	switch strings.ToLower(*format) {
	case "text":
		out = report.FormatText(res, !*noColor)
	case "markdown", "md":
		out = report.FormatMarkdown(res)
	case "json":
		out, err = report.FormatJSON(res)
		if err != nil {
			return err
		}
	case "sarif":
		out, err = report.FormatSARIF(res)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported format %q (expected text, markdown, json, sarif)", *format)
	}
	fmt.Print(out)

	if shouldFail(res.Summary, strings.ToLower(*failOn)) {
		os.Exit(3)
	}
	return nil
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:8090", "HTTP listen address")
	network := fs.String("network", "", "Default Gno.land network: mainnet (default, gnoland-1) or onyx (onyx-1)")
	rpcURL := fs.String("rpc", "", "Custom default Gno.land RPC endpoint (overrides --network preset)")
	registry := fs.String("registry", report.DefaultRegistryPath, "Default on-chain WardScan registry path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := fetcher.ResolveRPCAndNetwork(*network, *rpcURL)
	if err != nil {
		return err
	}
	srv := web.NewServer(cfg.RPCURL, *registry)
	srv.DefaultNetwork = cfg.Name
	srv.DefaultChainID = cfg.ChainID
	srv.DefaultWebBase = cfg.WebBaseURL
	fmt.Printf("WardScan workbench listening on http://%s (default network: %s [%s], RPC: %s)\n", *addr, srv.DefaultNetwork, srv.DefaultChainID, srv.DefaultRPC)
	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return httpServer.ListenAndServe()
}

func runMCP(args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	network := fs.String("network", "", "Default Gno.land network: mainnet (default, gnoland-1) or onyx (onyx-1)")
	rpcURL := fs.String("rpc", "", "Custom default Gno.land RPC endpoint (overrides --network preset)")
	registry := fs.String("registry", report.DefaultRegistryPath, "Default on-chain WardScan registry path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := fetcher.ResolveRPCAndNetwork(*network, *rpcURL)
	if err != nil {
		return err
	}
	srv := mcp.NewServer(cfg.RPCURL, *registry)
	srv.DefaultNetwork = cfg.Name
	return srv.Serve(context.Background(), os.Stdin, os.Stdout)
}

func runRules(args []string) error {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Emit rules as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rules := analyzer.AllRules()
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rules)
	}
	fmt.Printf("WardScan Deterministic Ruleset (%s — %d rules)\n\n", analyzer.RulesVersion, len(rules))
	for _, r := range rules {
		fmt.Printf("  %-6s  [%-8s]  %-22s  %s (%s)\n", r.ID, r.Severity, r.Category, r.Title, r.CWE)
	}
	return nil
}

func runAttest(args []string) error {
	fs := flag.NewFlagSet("attest", flag.ContinueOnError)
	network := fs.String("network", "", "Target Gno.land network: mainnet (default, gnoland-1) or onyx (onyx-1)")
	rpcURL := fs.String("rpc", "", "Custom Gno.land RPC endpoint (overrides --network preset)")
	registry := fs.String("registry", report.DefaultRegistryPath, "On-chain WardScan registry realm path")
	chainID := fs.String("chain-id", "", "Target Gno chain ID (defaults to gnoland-1 for mainnet or onyx-1 for onyx)")
	keyName := fs.String("key", "wardscan", "gnokey key name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("expected exactly 1 target (local path or gno.land/... package path)")
	}
	target := fs.Arg(0)
	cfg, err := resolveTargetNetwork(target, *network, *rpcURL)
	if err != nil {
		return err
	}
	effectiveChainID := strings.TrimSpace(*chainID)
	if effectiveChainID == "" {
		effectiveChainID = cfg.ChainID
	}

	bundle, err := loadBundle(target, *network, *rpcURL)
	if err != nil {
		return err
	}
	res := analyzer.AnalyzeBundle(bundle)
	fmt.Printf("# Target: %s | Network: %s (%s) | Score: %d/100 (%s) | SHA-256: %s\n", res.PkgPath, cfg.Name, effectiveChainID, res.Score, res.Grade, res.SourceSHA256)
	fmt.Println(report.BuildAttestCommand(res, *registry, effectiveChainID, cfg.RPCURL, *keyName))
	return nil
}

func loadBundle(target, network, rpcURL string) (*fetcher.SourceBundle, error) {
	isChain := strings.HasPrefix(target, "gno.land/") ||
		strings.HasPrefix(target, "https://onyx.testnets.gno.land/") ||
		strings.HasPrefix(target, "https://gno.land/") ||
		strings.HasPrefix(target, "/r/") ||
		strings.HasPrefix(target, "/p/")
	if isChain || (strings.TrimSpace(rpcURL) != "" && !pathExists(target)) {
		cfg, err := resolveTargetNetwork(target, network, rpcURL)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return fetcher.LoadFromRPC(ctx, cfg.RPCURL, target)
	}
	if strings.TrimSpace(network) != "" {
		if _, err := fetcher.ResolveNetwork(network); err != nil {
			return nil, err
		}
	}
	return fetcher.LoadLocal(target)
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func shouldFail(s analyzer.Summary, threshold string) bool {
	switch threshold {
	case "critical":
		return s.Critical > 0
	case "high":
		return s.Critical > 0 || s.High > 0
	case "medium":
		return s.Critical > 0 || s.High > 0 || s.Medium > 0
	case "low":
		return s.Total > 0
	default:
		return false
	}
}
