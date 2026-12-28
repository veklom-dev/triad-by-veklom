package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/veklom/triadd/internal/auth"
	"github.com/veklom/triadd/internal/db"
	triadredis "github.com/veklom/triadd/internal/redis"
)

type stubFailClosedLocks struct{}

func (l *stubFailClosedLocks) Ping(_ context.Context) error { return triadredis.ErrRedisUnavailable }
func (l *stubFailClosedLocks) Acquire(_ context.Context, _ triadredis.AcquireRequest) (*triadredis.AcquireResult, error) {
	return nil, triadredis.ErrRedisUnavailable
}
func (l *stubFailClosedLocks) Renew(_ context.Context, _, _ string, _ int64) (bool, float64, error) {
	return false, 0, triadredis.ErrRedisUnavailable
}
func (l *stubFailClosedLocks) Release(_ context.Context, _, _ string, _ bool) (bool, float64, error) {
	return false, 0, triadredis.ErrRedisUnavailable
}
func (l *stubFailClosedLocks) Status(_ context.Context, _ string) (*triadredis.LockStatusResult, error) {
	return nil, triadredis.ErrRedisUnavailable
}
func (l *stubFailClosedLocks) ListActiveLocks(_ context.Context) (map[string]triadredis.ActiveLock, error) {
	return nil, triadredis.ErrRedisUnavailable
}

type stubReadyLocks struct{}

func (l *stubReadyLocks) Ping(_ context.Context) error { return nil }
func (l *stubReadyLocks) Acquire(_ context.Context, req triadredis.AcquireRequest) (*triadredis.AcquireResult, error) {
	return &triadredis.AcquireResult{
		Acquired:   true,
		Key:        "lock:" + req.ResourceID + ":b0",
		ResourceID: req.ResourceID,
		ShardID:    "b0",
		Strategy:   "SHARDED_TRIAD",
		ClientID:   "client:test:abc",
		LatencyMs:  0.11,
		TTLMs:      500,
	}, nil
}
func (l *stubReadyLocks) Renew(_ context.Context, _, _ string, _ int64) (bool, float64, error) {
	return true, 0.1, nil
}
func (l *stubReadyLocks) Release(_ context.Context, _, _ string, _ bool) (bool, float64, error) {
	return true, 0.1, nil
}
func (l *stubReadyLocks) Status(_ context.Context, key string) (*triadredis.LockStatusResult, error) {
	return &triadredis.LockStatusResult{
		Key:            key,
		Held:           true,
		Owner:          "client:test:abc",
		TTLMsRemaining: 450,
	}, nil
}
func (l *stubReadyLocks) ListActiveLocks(_ context.Context) (map[string]triadredis.ActiveLock, error) {
	return map[string]triadredis.ActiveLock{}, nil
}

func TestServerEnforcesAuthQuarantineAndFailClosedSekedCore(t *testing.T) {
	key, _ := auth.DecodeKmsKeyMaterial("0123456789abcdef1032547698badcfe0123456789abcdef1032547698badcfe")
	verifier, _ := auth.NewVerifier(key, nil)
	store, err := db.Open(filepath.Join(t.TempDir(), "mcp_test.db"))
	if err != nil {
		t.Fatalf("db.Open failed: %v", err)
	}
	defer store.Close()

	_ = store.SetQuarantine(context.Background(), "inventory_sku_993", true, "audit-1", "Drift fault")
	srv := NewServer(verifier, &stubFailClosedLocks{}, nil, store)
	h := srv.Handler()

	// 1. Unauthenticated /api/locks/acquire -> 401
	req1 := httptest.NewRequest("POST", "/api/locks/acquire", bytes.NewBufferString(`{"resourceId":"inventory_sku_993"}`))
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated acquire, got %d", rec1.Code)
	}

	// 2. Authenticated acquire on quarantined resource -> 423 Locked
	tok, _ := verifier.SignOperatorToken("op-1", time.Hour)
	req2 := httptest.NewRequest("POST", "/api/locks/acquire", bytes.NewBufferString(`{"resourceId":"inventory_sku_993"}`))
	req2.Header.Set("Authorization", "Bearer "+tok)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusLocked {
		t.Fatalf("expected 423 Locked for quarantined resource, got %d", rec2.Code)
	}

	// 3. Authenticated acquire on non-quarantined resource when Redis is down -> 503 fail-closed
	req3 := httptest.NewRequest("POST", "/api/locks/acquire", bytes.NewBufferString(`{"resourceId":"clean_sku"}`))
	req3.Header.Set("Authorization", "Bearer "+tok)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 fail-closed when Redis unavailable, got %d", rec3.Code)
	}

	// 4. SEKED endpoints must FAIL CLOSED (503 CORE_UNAVAILABLE) when s.core == nil
	reqSeked := httptest.NewRequest("POST", "/api/seked/evaluate", bytes.NewBufferString(`{"e":7,"r":2,"c":8,"d":6,"s":8}`))
	recSeked := httptest.NewRecorder()
	h.ServeHTTP(recSeked, reqSeked)
	if recSeked.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 CORE_UNAVAILABLE for /api/seked/evaluate when core is nil, got %d", recSeked.Code)
	}

	req100k := httptest.NewRequest("POST", "/api/seked/verify-100k", bytes.NewBufferString(`{"profile":"triad_runtime"}`))
	rec100k := httptest.NewRecorder()
	h.ServeHTTP(rec100k, req100k)
	if rec100k.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 CORE_UNAVAILABLE for /api/seked/verify-100k when core is nil, got %d", rec100k.Code)
	}

	// 5. MCP triad_acquire_lock on quarantined resource -> -32004
	mcpReq := httptest.NewRequest("POST", "/api/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"triad_acquire_lock","arguments":{"resource_id":"inventory_sku_993"}},"id":1}`))
	mcpReq.Header.Set("Authorization", "Bearer "+tok)
	mcpRec := httptest.NewRecorder()
	h.ServeHTTP(mcpRec, mcpReq)
	var rpcResp struct {
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(mcpRec.Body.Bytes(), &rpcResp); err != nil || rpcResp.Error == nil || rpcResp.Error.Code != -32004 {
		t.Fatalf("expected MCP -32004 for quarantined resource, got %s", mcpRec.Body.String())
	}

	// 6. MCP triad_acquire_lock on clean resource returns snake_case fields & /api/locks/status returns held/ttlMsRemaining
	srvReady := NewServer(verifier, &stubReadyLocks{}, nil, store)
	mcpOkReq := httptest.NewRequest("POST", "/api/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"triad_acquire_lock","arguments":{"resource_id":"clean_sku"}},"id":2}`))
	mcpOkReq.Header.Set("Authorization", "Bearer "+tok)
	mcpOkRec := httptest.NewRecorder()
	srvReady.Handler().ServeHTTP(mcpOkRec, mcpOkReq)
	var mcpOkBody struct {
		Result struct {
			Data map[string]any `json:"data"`
		} `json:"result"`
	}
	if err := json.Unmarshal(mcpOkRec.Body.Bytes(), &mcpOkBody); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if mcpOkBody.Result.Data["lock_key"] != "lock:clean_sku:b0" || mcpOkBody.Result.Data["shard_id"] != "b0" || mcpOkBody.Result.Data["client_id"] == nil {
		t.Fatalf("expected snake_case lock_key/shard_id/client_id, got %+v", mcpOkBody.Result.Data)
	}

	stReq := httptest.NewRequest("GET", "/api/locks/status/lock:clean_sku:b0", nil)
	stReq.Header.Set("Authorization", "Bearer "+tok)
	stRec := httptest.NewRecorder()
	srvReady.Handler().ServeHTTP(stRec, stReq)
	var stBody map[string]any
	_ = json.Unmarshal(stRec.Body.Bytes(), &stBody)
	if stBody["held"] != true || stBody["ttlMsRemaining"] == nil {
		t.Fatalf("expected held and ttlMsRemaining in LockStatusResponse, got %+v", stBody)
	}
}

type stubCoreBackend struct {
	sekedDirective string
}

func (c *stubCoreBackend) Health(_ context.Context) (json.RawMessage, error) {
	return json.RawMessage(`{"status":"ok"}`), nil
}
func (c *stubCoreBackend) StepTelemetry(_ context.Context, _ any) (json.RawMessage, error) {
	return json.RawMessage(`{"dagRootHash":"abc123","nodes":[{"id":"node-01","pReal":[0.0,0.5,3.0],"pPred":[0.0,0.5,3.0],"vel":[0,0,0],"deviationMm":0.1,"dirty":false}]}`), nil
}
func (c *stubCoreBackend) GetDagRoot(_ context.Context) (json.RawMessage, error) {
	return json.RawMessage(`{"dagRootHash":"abc123"}`), nil
}
func (c *stubCoreBackend) SekedEvaluate(_ context.Context, _ any) (json.RawMessage, error) {
	dir := c.sekedDirective
	if dir == "" {
		dir = "EXECUTE"
	}
	return json.RawMessage(`{"directive":"` + dir + `","ratios":{"sigma":2.5,"ci":2.0,"si":1.2}}`), nil
}
func (c *stubCoreBackend) SekedVerify100k(_ context.Context, _ string) (json.RawMessage, error) {
	return json.RawMessage(`{"totalStatesEvaluated":100000,"zeroSingularities":true}`), nil
}
func (c *stubCoreBackend) CallRaw(_ context.Context, _ string, _ any) (json.RawMessage, error) {
	return json.RawMessage(`{"ok":true}`), nil
}

type stubManyLocksBackend struct {
	stubReadyLocks
	count int
}

func (l *stubManyLocksBackend) ListActiveLocks(_ context.Context) (map[string]triadredis.ActiveLock, error) {
	out := make(map[string]triadredis.ActiveLock, l.count)
	for i := 0; i < l.count; i++ {
		k := "lock:res:" + string(rune('a'+i))
		out[k] = triadredis.ActiveLock{Key: k}
	}
	return out, nil
}

func TestTriaddParityToolsRateLimitOriginAuditAndLockRenew(t *testing.T) {
	key, _ := auth.DecodeKmsKeyMaterial("0123456789abcdef1032547698badcfe0123456789abcdef1032547698badcfe")
	verifier, _ := auth.NewVerifier(key, nil)
	store, err := db.Open(filepath.Join(t.TempDir(), "mcp_parity_test.db"))
	if err != nil {
		t.Fatalf("db.Open failed: %v", err)
	}
	defer store.Close()

	coreStub := &stubCoreBackend{sekedDirective: "EXECUTE"}
	locksStub := &stubManyLocksBackend{count: 9}
	srv := NewServer(verifier, locksStub, coreStub, store)
	h := srv.Handler()
	tok, _ := verifier.SignOperatorToken("op-parity", time.Hour)

	// 1. tools/list exposes all 8 tools including triad_read_telemetry & triad_audit_transaction
	listReq := httptest.NewRequest("POST", "/api/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","method":"tools/list","params":{},"id":1}`))
	listRec := httptest.NewRecorder()
	h.ServeHTTP(listRec, listReq)
	var listResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("tools/list unmarshal failed: %v", err)
	}
	seen := map[string]bool{}
	for _, tool := range listResp.Result.Tools {
		seen[tool.Name] = true
	}
	if len(listResp.Result.Tools) != 8 || !seen["triad_read_telemetry"] || !seen["triad_audit_transaction"] {
		t.Fatalf("expected 8 MCP tools including triad_read_telemetry & triad_audit_transaction, got %+v", listResp.Result.Tools)
	}

	// 2. Step telemetry then invoke triad_read_telemetry
	stepReq := httptest.NewRequest("POST", "/api/telemetry/step", bytes.NewBufferString(`{"nodes":[{"nodeId":"node-01","pReal":[0,0.5,3.0]}]}`))
	stepReq.Header.Set("Authorization", "Bearer "+tok)
	stepRec := httptest.NewRecorder()
	h.ServeHTTP(stepRec, stepReq)
	if stepRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on telemetry step, got %d", stepRec.Code)
	}

	readReq := httptest.NewRequest("POST", "/api/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"triad_read_telemetry","arguments":{"node_id":"node-01"}},"id":2}`))
	readRec := httptest.NewRecorder()
	h.ServeHTTP(readRec, readReq)
	var readResp struct {
		Result struct {
			Data struct {
				Nodes []map[string]any `json:"nodes"`
			} `json:"data"`
		} `json:"result"`
	}
	if err := json.Unmarshal(readRec.Body.Bytes(), &readResp); err != nil || len(readResp.Result.Data.Nodes) != 1 {
		t.Fatalf("expected 1 node from triad_read_telemetry, got %s", readRec.Body.String())
	}
	if readResp.Result.Data.Nodes[0]["normalizedCoord"] == nil {
		t.Fatalf("expected normalizedCoord on triad_read_telemetry node")
	}

	// 3. triad_audit_transaction rejects unauthenticated (-32001 / 401) and succeeds authenticated with 3 opinions
	unauthMcpAudit := httptest.NewRequest("POST", "/api/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"triad_audit_transaction","arguments":{"resource_id":"sku_1"}},"id":3}`))
	unauthMcpRec := httptest.NewRecorder()
	h.ServeHTTP(unauthMcpRec, unauthMcpAudit)
	if unauthMcpRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated triad_audit_transaction, got %d", unauthMcpRec.Code)
	}

	// Active locks = 9 (>8) under ISM_TOP_SECRET triggers scopeViolation & QUARANTINED with 3 opinions
	mcpAuditReq := httptest.NewRequest("POST", "/api/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"triad_audit_transaction","arguments":{"resource_id":"sku_ts_1","ism_profile":"ISM_TOP_SECRET"}},"id":4}`))
	mcpAuditReq.Header.Set("Authorization", "Bearer "+tok)
	mcpAuditRec := httptest.NewRecorder()
	h.ServeHTTP(mcpAuditRec, mcpAuditReq)
	var auditRpc struct {
		Result struct {
			Data db.AuditSummaryRow `json:"data"`
		} `json:"result"`
	}
	if err := json.Unmarshal(mcpAuditRec.Body.Bytes(), &auditRpc); err != nil {
		t.Fatalf("audit rpc unmarshal failed: %v", err)
	}
	if auditRpc.Result.Data.Verdict != "QUARANTINED" {
		t.Fatalf("expected QUARANTINED for ISM_TOP_SECRET with >8 locks, got %s", auditRpc.Result.Data.Verdict)
	}
	var opinions []personaOpinion
	if err := json.Unmarshal(auditRpc.Result.Data.Opinions, &opinions); err != nil || len(opinions) != 3 {
		t.Fatalf("expected 3 persona opinions, got %s", string(auditRpc.Result.Data.Opinions))
	}

	// 4. SEKED HALT forces QUARANTINED even on normal ISM_SECRET audit
	coreStub.sekedDirective = "HALT"
	haltReq := httptest.NewRequest("POST", "/api/audit", bytes.NewBufferString(`{"targetResource":"clean_halt_test","ismProfile":"ISM_SECRET"}`))
	haltReq.Header.Set("Authorization", "Bearer "+tok)
	haltRec := httptest.NewRecorder()
	h.ServeHTTP(haltRec, haltReq)
	var haltRow db.AuditSummaryRow
	_ = json.Unmarshal(haltRec.Body.Bytes(), &haltRow)
	if haltRow.Verdict != "QUARANTINED" {
		t.Fatalf("expected QUARANTINED when SEKED emits HALT, got %s", haltRow.Verdict)
	}

	// 5. Lock renew supports verified X-Lock-Owner / ownerToken without Bearer token, rejects wrong owner with 401
	badRenewReq := httptest.NewRequest("POST", "/api/locks/renew", bytes.NewBufferString(`{"key":"lock:clean_sku:b0","ownerToken":"client:wrong:999","ttlMs":5000}`))
	badRenewRec := httptest.NewRecorder()
	h.ServeHTTP(badRenewRec, badRenewReq)
	if badRenewRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for mismatched ownerToken on /api/locks/renew, got %d", badRenewRec.Code)
	}

	goodRenewReq := httptest.NewRequest("POST", "/api/locks/renew", bytes.NewBufferString(`{"key":"lock:clean_sku:b0","ttlMs":5000}`))
	goodRenewReq.Header.Set("X-Lock-Owner", "client:test:abc")
	goodRenewRec := httptest.NewRecorder()
	h.ServeHTTP(goodRenewRec, goodRenewReq)
	if goodRenewRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for matching X-Lock-Owner on /api/locks/renew, got %d (%s)", goodRenewRec.Code, goodRenewRec.Body.String())
	}

	// 6. CSP header present & disallowed Origin rejected on POST with 403
	evilOriginReq := httptest.NewRequest("POST", "/api/seked/evaluate", bytes.NewBufferString(`{"e":5,"r":1,"c":8,"d":5,"s":8}`))
	evilOriginReq.Header.Set("Origin", "https://evil.example.com")
	evilOriginRec := httptest.NewRecorder()
	h.ServeHTTP(evilOriginRec, evilOriginReq)
	if evilOriginRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed Origin on POST, got %d", evilOriginRec.Code)
	}
	if evilOriginRec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("expected Content-Security-Policy header on response")
	}

	// 7. Auth rate limiter enforces 8 req/min -> 429 with Retry-After on 9th attempt
	for i := 0; i < 9; i++ {
		loginReq := httptest.NewRequest("POST", "/api/auth/login", bytes.NewBufferString(`{"operatorId":"op","passcode":"wrongpass123"}`))
		loginReq.RemoteAddr = "203.0.113.77:5555"
		loginRec := httptest.NewRecorder()
		h.ServeHTTP(loginRec, loginReq)
		if i < 8 && loginRec.Code == http.StatusTooManyRequests {
			t.Fatalf("unexpected 429 before 9th attempt at i=%d", i)
		}
		if i == 8 {
			if loginRec.Code != http.StatusTooManyRequests || loginRec.Header().Get("Retry-After") == "" {
				t.Fatalf("expected 429 with Retry-After on 9th login attempt, got %d", loginRec.Code)
			}
		}
	}
}
