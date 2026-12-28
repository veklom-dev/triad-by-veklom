package db

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestVerifyAuditChainBeyond500AndDetectsTamper(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "test_chain.db")
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open sqlite failed: %v", err)
	}
	defer store.Close()

	for i := 1; i <= 550; i++ {
		_, err := store.InsertChainedAudit(ctx, AuditSummaryRow{
			ID:                fmt.Sprintf("audit-%04d", i),
			Timestamp:         time.Now().UTC().Format(time.RFC3339Nano),
			TargetResource:    "inventory_sku_993",
			DagRootHash:       "abc123",
			Verdict:           "APPROVED",
			ConsensusScore:    99.6,
			IsmProfile:        "ISM_SECRET",
			ActorID:           "op-1",
			Opinions:          json.RawMessage(`[]`),
			AppliedThresholds: json.RawMessage(`{}`),
			AuditFlowLogs: []AuditFlowLogNode{{
				ID:          fmt.Sprintf("log-%d", i),
				Timestamp:   "2026-12-05T00:00:00Z",
				Operation:   "SET NX PX",
				Key:         "lock:inventory_sku_993:b0",
				Type:        "success",
				EntrySha256: Sha256Hex(fmt.Sprintf("entry-%d", i)),
			}},
			AiGuardrails: json.RawMessage(`{}`),
		})
		if err != nil {
			t.Fatalf("insert %d failed: %v", i, err)
		}
	}

	valid, count, err := store.VerifyAuditChain(ctx)
	if err != nil || !valid || count != 550 {
		t.Fatalf("expected valid chain across 550 rows, got valid=%v count=%d err=%v", valid, count, err)
	}

	// Attach valid human authorization on record #520
	target, err := store.GetAuditByID(ctx, "audit-0520")
	if err != nil || target == nil {
		t.Fatalf("GetAuditByID failed: %v", err)
	}
	authAt := time.Now().UTC().Format(time.RFC3339Nano)
	authSha := ComputeAuthorizationDigest(target.GroundTruthSha256, "APPROVE_OVERRIDE", "op-2", "Verified hardware sensor replacement", authAt)
	if err := store.InsertAuditAuthorization(ctx, target.ID, HumanAuthorizationRecord{
		Decision:            "APPROVE_OVERRIDE",
		OperatorID:          "op-2",
		Justification:       "Verified hardware sensor replacement",
		AuthorizedAt:        authAt,
		AuthorizationSha256: authSha,
	}); err != nil {
		t.Fatalf("InsertAuditAuthorization failed: %v", err)
	}
	if ok, _, err := store.VerifyAuditChain(ctx); err != nil || !ok {
		t.Fatalf("expected valid chain with human auth, got ok=%v err=%v", ok, err)
	}

	// Tamper with ground_truth_sha256 at row 501 without touching prev_audit_sha256 chain (or tamper verdict) -> must fail
	if _, err := store.db.ExecContext(ctx, "UPDATE audit_ledger SET verdict = 'REJECTED' WHERE id = 'audit-0501'"); err != nil {
		t.Fatalf("tamper update failed: %v", err)
	}
	rep, err := store.VerifyAuditChainDetailed(ctx)
	if err != nil {
		t.Fatalf("VerifyAuditChainDetailed failed: %v", err)
	}
	if rep.Valid || rep.FirstBrokenID != "audit-0501" {
		t.Fatalf("expected tamper detection at audit-0501, got %+v", rep)
	}
}
