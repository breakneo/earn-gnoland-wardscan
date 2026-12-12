package fetcher

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestComputeCanonicalSHA256Deterministic(t *testing.T) {
	a := []SourceFile{
		{Name: "b.gno", Content: "package x\r\nfunc B() {}\r\n"},
		{Name: "a.gno", Content: "package x\nfunc A() {}\n"},
	}
	b := []SourceFile{
		{Name: "a.gno", Content: "package x\nfunc A() {}\n"},
		{Name: "b.gno", Content: "package x\nfunc B() {}\n"},
	}
	ha := ComputeCanonicalSHA256(a)
	hb := ComputeCanonicalSHA256(b)
	if len(ha) != 64 || ha != hb {
		t.Fatalf("expected matching 64-char SHA256, got %q vs %q", ha, hb)
	}
}

func TestLoadLocalWardScan(t *testing.T) {
	dir := filepath.Join("..", "..", "contracts", "r", "wardscan")
	bundle, err := LoadLocal(dir)
	if err != nil {
		t.Fatalf("LoadLocal failed: %v", err)
	}
	if !strings.HasSuffix(bundle.PkgPath, "/wardscan") {
		t.Fatalf("unexpected pkgPath: %q", bundle.PkgPath)
	}
	if len(bundle.Files) != 2 {
		t.Fatalf("expected 2 non-test .gno files, got %d", len(bundle.Files))
	}
	if len(bundle.SourceSHA256) != 64 {
		t.Fatalf("expected 64-char sha256, got %q", bundle.SourceSHA256)
	}
}

func TestLoadFromRPCMockServer(t *testing.T) {
	files := map[string]string{
		"gno.land/r/demo/hello":           "gnomod.toml\nhello.gno\nhello_test.gno\n",
		"gno.land/r/demo/hello/hello.gno": "package hello\n// Render prints hello.\nfunc Render(path string) string { return \"ok\" }\n",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawHex := strings.TrimPrefix(r.URL.Query().Get("data"), "0x")
		decodedKey, err := hex.DecodeString(rawHex)
		if err != nil {
			http.Error(w, "bad hex", http.StatusBadRequest)
			return
		}
		val, ok := files[string(decodedKey)]
		if !ok {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": map[string]any{
					"response": map[string]any{
						"ResponseBase": map[string]any{"Error": "not found", "Data": ""},
					},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"response": map[string]any{
					"ResponseBase": map[string]any{
						"Error": nil,
						"Data":  base64.StdEncoding.EncodeToString([]byte(val)),
					},
				},
			},
		})
	}))
	defer srv.Close()

	bundle, err := LoadFromRPC(context.Background(), srv.URL, "gno.land/r/demo/hello")
	if err != nil {
		t.Fatalf("LoadFromRPC failed: %v", err)
	}
	if len(bundle.Files) != 1 || bundle.Files[0].Name != "hello.gno" {
		t.Fatalf("unexpected files: %+v", bundle.Files)
	}
	if len(bundle.SourceSHA256) != 64 {
		t.Fatalf("invalid sha256: %q", bundle.SourceSHA256)
	}
}

func TestDualNetworkResolution(t *testing.T) {
	// Default resolves to Gno.land Mainnet.
	defCfg, err := ResolveNetwork("")
	if err != nil {
		t.Fatalf("ResolveNetwork empty: %v", err)
	}
	if defCfg.Name != NetworkMainnet || defCfg.ChainID != DefaultMainnetChainID || defCfg.RPCURL != DefaultMainnetRPC || defCfg.WebBaseURL != DefaultMainnetWebBase {
		t.Fatalf("unexpected default mainnet config: %+v", defCfg)
	}

	// Explicit mainnet and onyx aliases.
	for _, alias := range []string{"mainnet", "MAINNET", "gnoland-1"} {
		cfg, err := ResolveNetwork(alias)
		if err != nil || cfg.ChainID != "gnoland-1" || cfg.RPCURL != "https://rpc.gno.land:443" {
			t.Fatalf("ResolveNetwork(%q) = %+v, %v", alias, cfg, err)
		}
	}
	for _, alias := range []string{"onyx", "ONYX", "onyx-1", "testnet"} {
		cfg, err := ResolveNetwork(alias)
		if err != nil || cfg.ChainID != "onyx-1" || cfg.RPCURL != "https://rpc.onyx.testnets.gno.land:443" {
			t.Fatalf("ResolveNetwork(%q) = %+v, %v", alias, cfg, err)
		}
	}

	// Invalid network returns an error.
	if _, err := ResolveNetwork("unknown-net"); err == nil {
		t.Fatal("expected error for unknown network")
	}

	// Custom RPC overrides preset RPC while inferring or respecting network.
	onyxInferred, err := ResolveRPCAndNetwork("", "https://rpc.onyx.testnets.gno.land:443/")
	if err != nil || onyxInferred.Name != NetworkOnyx || onyxInferred.ChainID != "onyx-1" || onyxInferred.RPCURL != "https://rpc.onyx.testnets.gno.land:443" {
		t.Fatalf("unexpected inferred onyx config: %+v, %v", onyxInferred, err)
	}
	customRPC, err := ResolveRPCAndNetwork("mainnet", "http://127.0.0.1:26657/")
	if err != nil || customRPC.Name != NetworkMainnet || customRPC.ChainID != "gnoland-1" || customRPC.RPCURL != "http://127.0.0.1:26657" {
		t.Fatalf("unexpected custom rpc config: %+v, %v", customRPC, err)
	}

	// Default RPC client targets mainnet.
	if got := NewRPCClient("").RPCURL; got != DefaultMainnetRPC {
		t.Fatalf("NewRPCClient(\"\").RPCURL = %q, want %q", got, DefaultMainnetRPC)
	}

	// PackageWebURL builds network-specific gnoweb URLs.
	if got := PackageWebURL(defCfg, "gno.land/r/demo/profile"); got != "https://gno.land/r/demo/profile" {
		t.Fatalf("unexpected mainnet web url: %q", got)
	}
	onyxCfg, _ := ResolveNetwork(NetworkOnyx)
	if got := PackageWebURL(onyxCfg, "gno.land/r/demo/profile"); got != "https://onyx.testnets.gno.land/r/demo/profile" {
		t.Fatalf("unexpected onyx web url: %q", got)
	}
}
