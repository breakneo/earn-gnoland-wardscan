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

	// 1. Index HTML
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "WardScan Security Workbench") {
		t.Fatalf("unexpected GET / response: %d", rec.Code)
	}

	// 2. Health & Rules
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("unexpected /api/health: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/rules", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"count":12`) {
		t.Fatalf("unexpected /api/rules: %d %s", rec.Code, rec.Body.String())
	}

	// 3. POST /api/scan on local wardscan realm -> 100/100 A+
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

	// 4. Empty target rejected cleanly with 400
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/scan", strings.NewReader(`{"target":""}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty target, got %d", rec.Code)
	}
}
