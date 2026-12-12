package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebEndpoints(t *testing.T) {
	srv := NewServer("", "")
	h := srv.Handler()

	// 1. Index HTML includes Mainnet/Onyx network switcher and Mainnet presets.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	htmlBody := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(htmlBody, "WardScan Security Workbench") ||
		!strings.Contains(htmlBody, "Mainnet (gnoland-1)") ||
		!strings.Contains(htmlBody, "Onyx Testnet (onyx-1)") ||
		!strings.Contains(htmlBody, "gno.land/r/demo/defi/grc20factory") ||
		!strings.Contains(htmlBody, "gno.land/r/demo/profile") {
		t.Fatalf("unexpected GET / response: %d", rec.Code)
	}

	// 2. Health & Rules default to Mainnet (gnoland-1) and expose both networks.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	healthBody := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(healthBody, `"status":"ok"`) ||
		!strings.Contains(healthBody, `"default_network":"mainnet"`) ||
		!strings.Contains(healthBody, `"default_chain_id":"gnoland-1"`) ||
		!strings.Contains(healthBody, `"https://rpc.gno.land:443"`) {
		t.Fatalf("unexpected /api/health: %d %s", rec.Code, healthBody)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/rules", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"count":12`) {
		t.Fatalf("unexpected /api/rules: %d %s", rec.Code, rec.Body.String())
	}

	// 3. POST /api/scan on local wardscan realm -> 100/100 A+ with Mainnet default attest command.
	body, _ := json.Marshal(map[string]string{
		"target": filepath.Join("..", "..", "contracts", "r", "wardscan"),
	})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/scan", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/scan failed: %d %s", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode /api/scan: %v", err)
	}
	resObj := payload["result"].(map[string]any)
	if resObj["grade"] != "A+" || int(resObj["score"].(float64)) != 100 {
		t.Fatalf("expected wardscan 100 A+, got %+v", resObj)
	}
	if !strings.HasPrefix(payload["badge_data_uri"].(string), "data:image/svg+xml;base64,") {
		t.Fatalf("missing SVG badge data URI")
	}
	if payload["network"] != "mainnet" || payload["chain_id"] != "gnoland-1" {
		t.Fatalf("expected default mainnet network metadata, got %+v", payload)
	}
	if !strings.Contains(payload["attest_cmd"].(string), `-chainid "gnoland-1"`) ||
		!strings.Contains(payload["attest_cmd"].(string), `-remote "https://rpc.gno.land:443"`) {
		t.Fatalf("unexpected mainnet attest_cmd: %s", payload["attest_cmd"])
	}
	if payload["web_url"] != "https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan" {
		t.Fatalf("unexpected mainnet web_url: %v", payload["web_url"])
	}

	// 4. POST /api/scan with network="onyx" matches onyx-1 and onyx gnoweb URL.
	onyxBody, _ := json.Marshal(map[string]string{
		"target":  filepath.Join("..", "..", "contracts", "r", "wardscan"),
		"network": "onyx",
	})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/scan", bytes.NewReader(onyxBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/scan (onyx) failed: %d %s", rec.Code, rec.Body.String())
	}
	var onyxPayload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &onyxPayload); err != nil {
		t.Fatalf("decode /api/scan (onyx): %v", err)
	}
	if onyxPayload["network"] != "onyx" || onyxPayload["chain_id"] != "onyx-1" {
		t.Fatalf("expected onyx metadata, got %+v", onyxPayload)
	}
	if !strings.Contains(onyxPayload["attest_cmd"].(string), `-chainid "onyx-1"`) ||
		!strings.Contains(onyxPayload["attest_cmd"].(string), `-remote "https://rpc.onyx.testnets.gno.land:443"`) {
		t.Fatalf("unexpected onyx attest_cmd: %s", onyxPayload["attest_cmd"])
	}
	if onyxPayload["web_url"] != "https://onyx.testnets.gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan" {
		t.Fatalf("unexpected onyx web_url: %v", onyxPayload["web_url"])
	}

	// 5. Empty target and unsupported network rejected cleanly with 400.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/scan", strings.NewReader(`{"target":""}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty target, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/scan", strings.NewReader(`{"target":"contracts/r/wardscan","network":"mars"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid network, got %d", rec.Code)
	}
}
