package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wardscan/wardscan/pkg/fetcher"
)

func TestResolveTargetNetwork(t *testing.T) {
	// Default targets Gno.land Mainnet.
	cfg, err := resolveTargetNetwork("gno.land/r/demo/profile", "", "")
	if err != nil {
		t.Fatalf("resolveTargetNetwork default: %v", err)
	}
	if cfg.Name != fetcher.NetworkMainnet || cfg.ChainID != "gnoland-1" || cfg.RPCURL != "https://rpc.gno.land:443" {
		t.Fatalf("unexpected default config: %+v", cfg)
	}

	// Explicit --network onyx resolves Onyx Testnet.
	cfg, err = resolveTargetNetwork("gno.land/r/demo/profile", "onyx", "")
	if err != nil {
		t.Fatalf("resolveTargetNetwork onyx: %v", err)
	}
	if cfg.Name != fetcher.NetworkOnyx || cfg.ChainID != "onyx-1" || cfg.RPCURL != "https://rpc.onyx.testnets.gno.land:443" {
		t.Fatalf("unexpected onyx config: %+v", cfg)
	}

	// Full Onyx URL target infers Onyx automatically when no flags are set.
	cfg, err = resolveTargetNetwork("https://onyx.testnets.gno.land/r/demo/profile", "", "")
	if err != nil {
		t.Fatalf("resolveTargetNetwork onyx url: %v", err)
	}
	if cfg.Name != fetcher.NetworkOnyx || cfg.ChainID != "onyx-1" {
		t.Fatalf("expected inferred onyx for onyx URL, got: %+v", cfg)
	}

	// Explicit custom RPC overrides preset RPC.
	cfg, err = resolveTargetNetwork("gno.land/r/demo/profile", "mainnet", "http://127.0.0.1:26657")
	if err != nil {
		t.Fatalf("resolveTargetNetwork custom rpc: %v", err)
	}
	if cfg.ChainID != "gnoland-1" || cfg.RPCURL != "http://127.0.0.1:26657" {
		t.Fatalf("unexpected custom rpc config: %+v", cfg)
	}

	// Invalid network returns an error.
	if _, err := resolveTargetNetwork("gno.land/r/demo/profile", "invalid", ""); err == nil {
		t.Fatal("expected error for invalid network")
	}
}

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := fn()
	_ = w.Close()
	os.Stdout = orig
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	return buf.String(), runErr
}

func TestRunAttestDualNetwork(t *testing.T) {
	wardscanDir := filepath.Join("..", "..", "contracts", "r", "wardscan")

	// Default attest targets Mainnet (gnoland-1).
	out, err := captureStdout(t, func() error {
		return runAttest([]string{wardscanDir})
	})
	if err != nil {
		t.Fatalf("runAttest mainnet failed: %v", err)
	}
	if !strings.Contains(out, `-chainid "gnoland-1"`) || !strings.Contains(out, `-remote "https://rpc.gno.land:443"`) {
		t.Fatalf("expected mainnet gnoland-1 command, got:\n%s", out)
	}

	// --network onyx targets Onyx (onyx-1).
	out, err = captureStdout(t, func() error {
		return runAttest([]string{"--network", "onyx", wardscanDir})
	})
	if err != nil {
		t.Fatalf("runAttest onyx failed: %v", err)
	}
	if !strings.Contains(out, `-chainid "onyx-1"`) || !strings.Contains(out, `-remote "https://rpc.onyx.testnets.gno.land:443"`) {
		t.Fatalf("expected onyx-1 command, got:\n%s", out)
	}

	// Unknown network fails cleanly.
	if err := runAttest([]string{"--network", "devnet", wardscanDir}); err == nil {
		t.Fatal("expected error for unknown --network")
	}
}
