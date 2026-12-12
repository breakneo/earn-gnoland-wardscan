// Package fetcher loads Gno package/realm source bundles from local directories
// or live Gno.land RPC nodes via ABCI vm/qfile queries, and computes canonical
// SHA-256 source fingerprints.
package fetcher

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// NetworkMainnet identifies Gno.land Mainnet (gnoland-1).
	NetworkMainnet = "mainnet"
	// NetworkOnyx identifies Gno.land Onyx Testnet (onyx-1).
	NetworkOnyx = "onyx"

	// DefaultMainnetRPC is the public Gno.land Mainnet (gnoland-1) RPC endpoint.
	DefaultMainnetRPC = "https://rpc.gno.land:443"
	// DefaultMainnetChainID is the Gno.land Mainnet chain ID.
	DefaultMainnetChainID = "gnoland-1"
	// DefaultMainnetWebBase is the Gno.land Mainnet gnoweb base URL.
	DefaultMainnetWebBase = "https://gno.land"

	// DefaultOnyxRPC is the public Onyx testnet (onyx-1) RPC endpoint.
	DefaultOnyxRPC = "https://rpc.onyx.testnets.gno.land:443"
	// DefaultOnyxChainID is the Onyx testnet chain ID.
	DefaultOnyxChainID = "onyx-1"
	// DefaultOnyxWebBase is the Onyx testnet gnoweb base URL.
	DefaultOnyxWebBase = "https://onyx.testnets.gno.land"

	// DefaultRPC points to Gno.land Mainnet by default.
	DefaultRPC = DefaultMainnetRPC
	// DefaultChainID points to Gno.land Mainnet by default.
	DefaultChainID = DefaultMainnetChainID
)

// NetworkConfig describes the RPC, chain ID, and gnoweb URL for a Gno network.
type NetworkConfig struct {
	Name       string `json:"name"`
	ChainID    string `json:"chain_id"`
	RPCURL     string `json:"rpc_url"`
	WebBaseURL string `json:"web_base_url"`
}

// ResolveNetwork resolves a network alias ("", "mainnet", "gnoland-1", "onyx",
// "onyx-1") into its canonical NetworkConfig.
func ResolveNetwork(name string) (NetworkConfig, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", NetworkMainnet, DefaultMainnetChainID:
		return NetworkConfig{
			Name:       NetworkMainnet,
			ChainID:    DefaultMainnetChainID,
			RPCURL:     DefaultMainnetRPC,
			WebBaseURL: DefaultMainnetWebBase,
		}, nil
	case NetworkOnyx, DefaultOnyxChainID, "testnet":
		return NetworkConfig{
			Name:       NetworkOnyx,
			ChainID:    DefaultOnyxChainID,
			RPCURL:     DefaultOnyxRPC,
			WebBaseURL: DefaultOnyxWebBase,
		}, nil
	default:
		return NetworkConfig{}, fmt.Errorf("unsupported network %q (expected mainnet or onyx)", name)
	}
}

// InferNetworkFromRPC infers the Gno network profile from an RPC URL or web URL.
func InferNetworkFromRPC(rpcURL string) NetworkConfig {
	low := strings.ToLower(strings.TrimSpace(rpcURL))
	if strings.Contains(low, "onyx") {
		return NetworkConfig{
			Name:       NetworkOnyx,
			ChainID:    DefaultOnyxChainID,
			RPCURL:     DefaultOnyxRPC,
			WebBaseURL: DefaultOnyxWebBase,
		}
	}
	return NetworkConfig{
		Name:       NetworkMainnet,
		ChainID:    DefaultMainnetChainID,
		RPCURL:     DefaultMainnetRPC,
		WebBaseURL: DefaultMainnetWebBase,
	}
}

// ResolveRPCAndNetwork resolves effective network metadata and RPC URL from
// optional --network and --rpc overrides. Explicit rpcURL takes precedence over
// the preset network RPC while preserving matched chain metadata.
func ResolveRPCAndNetwork(network, rpcURL string) (NetworkConfig, error) {
	cleanNet := strings.TrimSpace(network)
	cleanRPC := strings.TrimRight(strings.TrimSpace(rpcURL), "/")

	if cleanNet != "" {
		cfg, err := ResolveNetwork(cleanNet)
		if err != nil {
			return NetworkConfig{}, err
		}
		if cleanRPC != "" {
			cfg.RPCURL = cleanRPC
		}
		return cfg, nil
	}

	if cleanRPC != "" {
		cfg := InferNetworkFromRPC(cleanRPC)
		cfg.RPCURL = cleanRPC
		return cfg, nil
	}

	return ResolveNetwork(NetworkMainnet)
}

// PackageWebURL returns the gnoweb URL for pkgPath on cfg (e.g.
// https://gno.land/r/...), or "" if pkgPath is not a gno.land/... path.
func PackageWebURL(cfg NetworkConfig, pkgPath string) string {
	clean := strings.TrimSpace(pkgPath)
	clean = strings.TrimPrefix(clean, "https://onyx.testnets.gno.land/")
	clean = strings.TrimPrefix(clean, "https://gno.land/")
	clean = strings.TrimPrefix(clean, "/")
	if strings.HasPrefix(clean, "gno.land/") {
		clean = strings.TrimPrefix(clean, "gno.land/")
	} else if !strings.HasPrefix(clean, "r/") && !strings.HasPrefix(clean, "p/") {
		return ""
	}
	base := strings.TrimRight(cfg.WebBaseURL, "/")
	if base == "" {
		base = DefaultMainnetWebBase
	}
	return base + "/" + clean
}

// SourceFile represents a single Gno source file within a package bundle.
type SourceFile struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

// SourceBundle contains all non-test .gno files for a package/realm along with
// its resolved package path and deterministic canonical SHA-256 fingerprint.
type SourceBundle struct {
	PkgPath      string       `json:"pkg_path"`
	Source       string       `json:"source"` // "local" or RPC URL
	Files        []SourceFile `json:"files"`
	SourceSHA256 string       `json:"source_sha256"`
}

var moduleLineRe = regexp.MustCompile(`(?m)^\s*module\s*=\s*"([^"]+)"`)

// ComputeCanonicalSHA256 computes a deterministic SHA-256 digest over all
// non-test .gno files sorted lexicographically by filename.
func ComputeCanonicalSHA256(files []SourceFile) string {
	sorted := make([]SourceFile, len(files))
	copy(sorted, files)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Name < sorted[j].Name
	})
	h := sha256.New()
	for _, f := range sorted {
		// Normalize CRLF -> LF so fingerprints match across OSes and RPC.
		norm := strings.ReplaceAll(f.Content, "\r\n", "\n")
		_, _ = io.WriteString(h, f.Name)
		_, _ = io.WriteString(h, "\n")
		_, _ = io.WriteString(h, norm)
		_, _ = io.WriteString(h, "\n")
	}
	return hex.EncodeToString(h.Sum(nil))
}

// IsAnalyzableGnoFile returns true for non-test .gno source files.
func IsAnalyzableGnoFile(name string) bool {
	if !strings.HasSuffix(name, ".gno") {
		return false
	}
	if strings.HasSuffix(name, "_test.gno") || strings.HasSuffix(name, "_filetest.gno") {
		return false
	}
	return true
}

// LoadLocal reads all non-test .gno files from dir (or a single .gno file path)
// and resolves PkgPath from gnomod.toml when present.
func LoadLocal(target string) (*SourceBundle, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", target, err)
	}

	var dir string
	var files []SourceFile
	if !info.IsDir() {
		if !strings.HasSuffix(target, ".gno") {
			return nil, fmt.Errorf("file %q is not a .gno file", target)
		}
		raw, err := os.ReadFile(target)
		if err != nil {
			return nil, fmt.Errorf("read %q: %w", target, err)
		}
		dir = filepath.Dir(target)
		files = append(files, SourceFile{
			Name:    filepath.Base(target),
			Content: string(raw),
		})
	} else {
		dir = target
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("read dir %q: %w", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if !IsAnalyzableGnoFile(e.Name()) {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				return nil, fmt.Errorf("read %q: %w", e.Name(), err)
			}
			files = append(files, SourceFile{
				Name:    e.Name(),
				Content: string(raw),
			})
		}
	}

	if len(files) == 0 {
		return nil, fmt.Errorf("no analyzable .gno files found in %q", target)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })

	pkgPath := detectModulePath(dir)
	if pkgPath == "" {
		abs, err := filepath.Abs(dir)
		if err == nil {
			pkgPath = filepath.Base(abs)
		} else {
			pkgPath = dir
		}
	}

	return &SourceBundle{
		PkgPath:      pkgPath,
		Source:       "local:" + dir,
		Files:        files,
		SourceSHA256: ComputeCanonicalSHA256(files),
	}, nil
}

func detectModulePath(dir string) string {
	raw, err := os.ReadFile(filepath.Join(dir, "gnomod.toml"))
	if err != nil {
		return ""
	}
	m := moduleLineRe.FindSubmatch(raw)
	if len(m) == 2 {
		return strings.TrimSpace(string(m[1]))
	}
	return ""
}

type abciQueryResponse struct {
	Result struct {
		Response struct {
			ResponseBase struct {
				Error any    `json:"Error"`
				Data  string `json:"Data"`
				Log   string `json:"Log"`
			} `json:"ResponseBase"`
		} `json:"response"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    string `json:"data"`
	} `json:"error"`
}

// RPCClient fetches live Gno package sources from a Gno.land Tendermint/BFT2 RPC.
type RPCClient struct {
	RPCURL     string
	HTTPClient *http.Client
}

// NewRPCClient returns an RPCClient targeting rpcURL (defaults to DefaultMainnetRPC).
func NewRPCClient(rpcURL string) *RPCClient {
	if strings.TrimSpace(rpcURL) == "" {
		rpcURL = DefaultMainnetRPC
	}
	return &RPCClient{
		RPCURL: strings.TrimRight(strings.TrimSpace(rpcURL), "/"),
		HTTPClient: &http.Client{
			Timeout: 20 * time.Second,
		},
	}
}

// ABCIQuery executes an abci_query against path with raw string data.
func (c *RPCClient) ABCIQuery(ctx context.Context, path, data string) ([]byte, error) {
	hexData := "0x" + hex.EncodeToString([]byte(data))
	endpoint := fmt.Sprintf(
		"%s/abci_query?path=%s&data=%s",
		c.RPCURL,
		url.QueryEscape(`"`+path+`"`),
		url.QueryEscape(hexData),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("rpc request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("rpc HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed abciQueryResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("decode rpc json: %w", err)
	}
	if parsed.Error != nil {
		return nil, fmt.Errorf("rpc error %d: %s (%s)", parsed.Error.Code, parsed.Error.Message, parsed.Error.Data)
	}
	if parsed.Result.Response.ResponseBase.Error != nil {
		return nil, fmt.Errorf("abci error: %v (%s)", parsed.Result.Response.ResponseBase.Error, parsed.Result.Response.ResponseBase.Log)
	}
	if parsed.Result.Response.ResponseBase.Data == "" {
		return nil, errors.New("abci query returned empty data (package or file not found)")
	}
	decoded, err := base64.StdEncoding.DecodeString(parsed.Result.Response.ResponseBase.Data)
	if err != nil {
		return nil, fmt.Errorf("base64 decode abci data: %w", err)
	}
	return decoded, nil
}

// LoadFromRPC fetches every non-test .gno file deployed at pkgPath via vm/qfile.
func (c *RPCClient) LoadFromRPC(ctx context.Context, pkgPath string) (*SourceBundle, error) {
	cleanPkg := strings.TrimSpace(pkgPath)
	cleanPkg = strings.TrimPrefix(cleanPkg, "https://onyx.testnets.gno.land/")
	cleanPkg = strings.TrimPrefix(cleanPkg, "https://gno.land/")
	cleanPkg = strings.TrimPrefix(cleanPkg, "/")
	if !strings.HasPrefix(cleanPkg, "gno.land/") {
		if strings.HasPrefix(cleanPkg, "r/") || strings.HasPrefix(cleanPkg, "p/") {
			cleanPkg = "gno.land/" + cleanPkg
		} else {
			return nil, fmt.Errorf("invalid Gno package path %q (expected gno.land/r/... or gno.land/p/...)", pkgPath)
		}
	}

	listBytes, err := c.ABCIQuery(ctx, "vm/qfile", cleanPkg)
	if err != nil {
		return nil, fmt.Errorf("list files for %q: %w", cleanPkg, err)
	}

	var fileNames []string
	for _, line := range strings.Split(string(listBytes), "\n") {
		name := strings.TrimSpace(line)
		if name == "" {
			continue
		}
		if IsAnalyzableGnoFile(name) {
			fileNames = append(fileNames, name)
		}
	}
	if len(fileNames) == 0 {
		return nil, fmt.Errorf("no analyzable .gno files found on-chain at %q", cleanPkg)
	}
	sort.Strings(fileNames)

	files := make([]SourceFile, 0, len(fileNames))
	for _, name := range fileNames {
		raw, err := c.ABCIQuery(ctx, "vm/qfile", cleanPkg+"/"+name)
		if err != nil {
			return nil, fmt.Errorf("fetch %s/%s: %w", cleanPkg, name, err)
		}
		files = append(files, SourceFile{
			Name:    name,
			Content: string(raw),
		})
	}

	return &SourceBundle{
		PkgPath:      cleanPkg,
		Source:       c.RPCURL,
		Files:        files,
		SourceSHA256: ComputeCanonicalSHA256(files),
	}, nil
}

// LoadFromRPC is a convenience helper using NewRPCClient(rpcURL).LoadFromRPC.
func LoadFromRPC(ctx context.Context, rpcURL, pkgPath string) (*SourceBundle, error) {
	return NewRPCClient(rpcURL).LoadFromRPC(ctx, pkgPath)
}
