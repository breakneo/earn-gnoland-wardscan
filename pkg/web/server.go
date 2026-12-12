// Package web serves WardScan's single-binary embedded security workbench UI
// and JSON scanning API.
package web

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/wardscan/wardscan/pkg/analyzer"
	"github.com/wardscan/wardscan/pkg/fetcher"
	"github.com/wardscan/wardscan/pkg/report"
)

//go:embed index.html
var indexHTML []byte

// Server encapsulates HTTP handlers for WardScan's interactive workbench.
type Server struct {
	DefaultNetwork  string
	DefaultChainID  string
	DefaultRPC      string
	DefaultWebBase  string
	DefaultRegistry string
}

// NewServer constructs a web Server with Mainnet-first default RPC and registry paths.
func NewServer(defaultRPC, defaultRegistry string) *Server {
	cfg, _ := fetcher.ResolveRPCAndNetwork("", defaultRPC)
	if strings.TrimSpace(defaultRegistry) == "" {
		defaultRegistry = report.DefaultRegistryPath
	}
	return &Server{
		DefaultNetwork:  cfg.Name,
		DefaultChainID:  cfg.ChainID,
		DefaultRPC:      cfg.RPCURL,
		DefaultWebBase:  cfg.WebBaseURL,
		DefaultRegistry: defaultRegistry,
	}
}

// Handler returns the http.Handler mounting UI and API routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/rules", s.handleRules)
	mux.HandleFunc("/api/scan", s.handleScan)
	return mux
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(indexHTML)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	mainnetCfg, _ := fetcher.ResolveNetwork(fetcher.NetworkMainnet)
	onyxCfg, _ := fetcher.ResolveNetwork(fetcher.NetworkOnyx)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ok",
		"rules_version":    analyzer.RulesVersion,
		"default_network":  s.DefaultNetwork,
		"default_chain_id": s.DefaultChainID,
		"default_rpc":      s.DefaultRPC,
		"default_web_base": s.DefaultWebBase,
		"default_registry": s.DefaultRegistry,
		"networks": map[string]fetcher.NetworkConfig{
			fetcher.NetworkMainnet: mainnetCfg,
			fetcher.NetworkOnyx:    onyxCfg,
		},
	})
}

func (s *Server) handleRules(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"rules_version": analyzer.RulesVersion,
		"count":         len(analyzer.AllRules()),
		"rules":         analyzer.AllRules(),
	})
}

type scanRequest struct {
	Target  string `json:"target"`
	Network string `json:"network"`
	RPCURL  string `json:"rpc_url"`
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	var req scanRequest
	switch r.Method {
	case http.MethodGet:
		req.Target = strings.TrimSpace(r.URL.Query().Get("target"))
		if req.Target == "" {
			req.Target = strings.TrimSpace(r.URL.Query().Get("pkg"))
		}
		req.Network = strings.TrimSpace(r.URL.Query().Get("network"))
		req.RPCURL = strings.TrimSpace(r.URL.Query().Get("rpc"))
	case http.MethodPost:
		defer r.Body.Close()
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request: " + err.Error()})
			return
		}
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "use GET or POST"})
		return
	}

	target := strings.TrimSpace(req.Target)
	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target is required"})
		return
	}
	cfg, err := s.resolveRequestNetwork(req.Network, req.RPCURL, target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	bundle, err := loadTarget(r.Context(), target, cfg.RPCURL)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res := analyzer.AnalyzeBundle(bundle)
	writeJSON(w, http.StatusOK, map[string]any{
		"network":        cfg.Name,
		"chain_id":       cfg.ChainID,
		"rpc_url":        cfg.RPCURL,
		"web_url":        fetcher.PackageWebURL(cfg, res.PkgPath),
		"registry_url":   fetcher.PackageWebURL(cfg, s.DefaultRegistry),
		"result":         res,
		"files":          bundle.Files,
		"badge_data_uri": report.BadgeDataURI(res.Grade, res.Score),
		"attest_cmd":     report.BuildAttestCommand(res, s.DefaultRegistry, cfg.ChainID, cfg.RPCURL, "wardscan"),
		"markdown":       report.FormatMarkdown(res),
	})
}

func (s *Server) resolveRequestNetwork(network, rpcURL, target string) (fetcher.NetworkConfig, error) {
	cleanNet := strings.TrimSpace(network)
	cleanRPC := strings.TrimSpace(rpcURL)
	if cleanNet == "" && cleanRPC == "" {
		if strings.HasPrefix(target, "https://onyx.testnets.gno.land/") {
			return fetcher.ResolveNetwork(fetcher.NetworkOnyx)
		}
		if strings.HasPrefix(target, "https://gno.land/") {
			return fetcher.ResolveNetwork(fetcher.NetworkMainnet)
		}
		return fetcher.ResolveRPCAndNetwork(s.DefaultNetwork, s.DefaultRPC)
	}
	return fetcher.ResolveRPCAndNetwork(cleanNet, cleanRPC)
}

func loadTarget(ctx context.Context, target, rpcURL string) (*fetcher.SourceBundle, error) {
	if isChainTarget(target) {
		return fetcher.LoadFromRPC(ctx, rpcURL, target)
	}
	return fetcher.LoadLocal(target)
}

func isChainTarget(target string) bool {
	return strings.HasPrefix(target, "gno.land/") ||
		strings.HasPrefix(target, "https://onyx.testnets.gno.land/") ||
		strings.HasPrefix(target, "https://gno.land/") ||
		strings.HasPrefix(target, "/r/") ||
		strings.HasPrefix(target, "/p/")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
