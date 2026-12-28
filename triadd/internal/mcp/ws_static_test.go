package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/veklom/triadd/internal/auth"
	"github.com/veklom/triadd/internal/db"
)

type stubWsCore struct{}

func (c *stubWsCore) Health(_ context.Context) (json.RawMessage, error) {
	return json.RawMessage(`{"status":"ok"}`), nil
}
func (c *stubWsCore) StepTelemetry(_ context.Context, _ any) (json.RawMessage, error) {
	return json.RawMessage(`{"dagRoot":"abcd1234","nodes":[{"id":"ws-node-1","pos":[0.1,0.2,0.3],"vel":[0,0,0]}],"ringBuffer":[]}`), nil
}
func (c *stubWsCore) GetDagRoot(_ context.Context) (json.RawMessage, error) {
	return json.RawMessage(`{"dagRoot":"abcd1234"}`), nil
}
func (c *stubWsCore) SekedEvaluate(_ context.Context, _ any) (json.RawMessage, error) {
	return json.RawMessage(`{"directive":"EXECUTE"}`), nil
}
func (c *stubWsCore) SekedVerify100k(_ context.Context, _ string) (json.RawMessage, error) {
	return json.RawMessage(`{"zeroSingularities":true}`), nil
}
func (c *stubWsCore) CallRaw(_ context.Context, _ string, _ any) (json.RawMessage, error) {
	return json.RawMessage(`{}`), nil
}

func TestWebSocketTelemetryIngestAndStaticUI(t *testing.T) {
	key, _ := auth.DecodeKmsKeyMaterial("0123456789abcdef1032547698badcfe0123456789abcdef1032547698badcfe")
	verifier, _ := auth.NewVerifier(key, nil)
	store, err := db.Open(filepath.Join(t.TempDir(), "ws_test.db"))
	if err != nil {
		t.Fatalf("db.Open failed: %v", err)
	}
	defer store.Close()

	srv := NewServer(verifier, &stubReadyLocks{}, &stubWsCore{}, store)

	// Stage a temporary webDir with index.html
	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<!doctype html><title>Triad Console</title>"), 0644); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	srv.SetWebDir(webDir)

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Verify SPA UI serving + read-only discovery endpoints
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", resp.StatusCode)
	}

	mcpCard, err := http.Get(ts.URL + "/.well-known/mcp.json")
	if err != nil {
		t.Fatalf("GET /.well-known/mcp.json: %v", err)
	}
	mcpCard.Body.Close()
	if mcpCard.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /.well-known/mcp.json, got %d", mcpCard.StatusCode)
	}

	// 2. Unauthenticated WS upgrade must return 401
	unauthResp, err := http.Get(ts.URL + "/api/ws/telemetry")
	if err != nil {
		t.Fatalf("GET /api/ws/telemetry: %v", err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated WS telemetry, got %d", unauthResp.StatusCode)
	}

	// 3. Authenticated RFC 6455 WebSocket handshake & telemetry frame roundtrip
	tok, err := verifier.SignOperatorToken("ws-operator", time.Hour)
	if err != nil {
		t.Fatalf("SignOperatorToken: %v", err)
	}

	addr := strings.TrimPrefix(ts.URL, "http://")
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()

	reqStr := "GET /api/ws/telemetry HTTP/1.1\r\n" +
		"Host: " + addr + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Authorization: Bearer " + tok + "\r\n\r\n"
	if _, err := conn.Write([]byte(reqStr)); err != nil {
		t.Fatalf("write handshake: %v", err)
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101 Switching Protocols") {
		t.Fatalf("expected 101 Switching Protocols, got %q (err=%v)", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read header: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	// Send masked client text frame
	payload := []byte(`{"dt":0.016,"nodes":[{"id":"ws-node-1","pos":[0.1,0.2,0.3],"vel":[0,0,0],"mass":1.0,"k":10.0,"gamma":2.0}]}`)
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	frame := make([]byte, 0, 2+4+len(payload))
	frame = append(frame, 0x81, byte(0x80|len(payload)))
	frame = append(frame, mask[:]...)
	for i, b := range payload {
		frame = append(frame, b^mask[i%4])
	}
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("write ws frame: %v", err)
	}

	opcode, respPayload, err := readWSFrame(br)
	if err != nil {
		t.Fatalf("readWSFrame: %v", err)
	}
	if opcode != 0x1 {
		t.Fatalf("expected text frame (1), got %d", opcode)
	}
	var parsed map[string]any
	if err := json.Unmarshal(respPayload, &parsed); err != nil {
		t.Fatalf("unmarshal ws response: %v", err)
	}
	if _, ok := parsed["dagRoot"]; !ok {
		t.Fatalf("expected dagRoot in ws telemetry response, got %s", string(respPayload))
	}
}

func TestTopSecretCaseInsensitiveDualControlAndZeroWidthRejection(t *testing.T) {
	key, _ := auth.DecodeKmsKeyMaterial("0123456789abcdef1032547698badcfe0123456789abcdef1032547698badcfe")
	verifier, _ := auth.NewVerifier(key, nil)
	store, err := db.Open(filepath.Join(t.TempDir(), "dual_ctrl_test.db"))
	if err != nil {
		t.Fatalf("db.Open failed: %v", err)
	}
	defer store.Close()

	srv := NewServer(verifier, &stubReadyLocks{}, &stubWsCore{}, store)
	h := srv.Handler()

	tokLower, _ := verifier.SignOperatorToken("admin-alpha", time.Hour)
	tokUpper, _ := verifier.SignOperatorToken("ADMIN-ALPHA", time.Hour)
	tokSecond, _ := verifier.SignOperatorToken("admin-bravo", time.Hour)

	// 1. Trigger ISM_TOP_SECRET anomaly audit as "admin-alpha"
	reqAudit := httptest.NewRequest("POST", "/api/audit", strings.NewReader(`{"targetResource":"classified_vault","ismProfile":"ISM_TOP_SECRET","forceAnomaly":true}`))
	reqAudit.Header.Set("Authorization", "Bearer "+tokLower)
	recAudit := httptest.NewRecorder()
	h.ServeHTTP(recAudit, reqAudit)
	if recAudit.Code != http.StatusOK {
		t.Fatalf("expected 200 on audit run, got %d: %s", recAudit.Code, recAudit.Body.String())
	}
	var auditResp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(recAudit.Body.Bytes(), &auditResp); err != nil || auditResp.ID == "" {
		t.Fatalf("missing audit id: %s", recAudit.Body.String())
	}

	// 2. Attempt self-authorization with different casing ("ADMIN-ALPHA") -> must 403 Forbidden
	reqCase := httptest.NewRequest("POST", "/api/audit/"+auditResp.ID+"/authorize", strings.NewReader(`{"decision":"APPROVE_OVERRIDE","confirmResourceId":"classified_vault","justification":"Valid second operator justification text"}`))
	reqCase.Header.Set("Authorization", "Bearer "+tokUpper)
	recCase := httptest.NewRecorder()
	h.ServeHTTP(recCase, reqCase)
	if recCase.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on case-variant self-authorization, got %d: %s", recCase.Code, recCase.Body.String())
	}

	// 3. Attempt zero-width invisible character justification as second operator -> must 400 Bad Request
	zwPayload := `{"decision":"APPROVE_OVERRIDE","confirmResourceId":"classified_vault","justification":"` + strings.Repeat("\u200b", 20) + `"}`
	reqZW := httptest.NewRequest("POST", "/api/audit/"+auditResp.ID+"/authorize", strings.NewReader(zwPayload))
	reqZW.Header.Set("Authorization", "Bearer "+tokSecond)
	recZW := httptest.NewRecorder()
	h.ServeHTTP(recZW, reqZW)
	if recZW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on zero-width invisible justification, got %d: %s", recZW.Code, recZW.Body.String())
	}

	// 4. Genuine second operator with real justification -> 200 OK
	reqOK := httptest.NewRequest("POST", "/api/audit/"+auditResp.ID+"/authorize", strings.NewReader(`{"decision":"APPROVE_OVERRIDE","confirmResourceId":"classified_vault","justification":"Independent second-operator clearance verified"}`))
	reqOK.Header.Set("Authorization", "Bearer "+tokSecond)
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid dual-control authorization, got %d: %s", recOK.Code, recOK.Body.String())
	}
}
