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
