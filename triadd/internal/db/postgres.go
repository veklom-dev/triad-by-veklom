package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

const pgAuditChainAdvisoryLockKey int64 = 72819401

// Backend is satisfied by both *Store (SQLite WAL) and *PostgresStore (PostgreSQL HA).
type Backend interface {
	Close() error
	VerifyHealth(ctx context.Context) (*HealthSummary, error)
	GetOperatorCredential(ctx context.Context) (*OperatorCredential, error)
	ClaimInitialOperator(ctx context.Context, cred OperatorCredential) (bool, error)
	GetAuthLockout(ctx context.Context, operatorID string) (*AuthLockoutRecord, error)
	RecordAuthFailure(ctx context.Context, operatorID string, maxAttempts int, lockoutMs int64, nowMs int64) (*AuthLockoutRecord, error)
	ClearAuthLockout(ctx context.Context, operatorID string)
	SaveLicenseGrant(ctx context.Context, g LicenseGrant) error
	GetLicenseGrant(ctx context.Context) (*LicenseGrant, error)
	IsTokenRevoked(ctx context.Context, jti string) (bool, error)
	RevokeToken(ctx context.Context, jti string, expiresAtMs int64) error
	IsResourceQuarantined(ctx context.Context, resourceID string) (bool, string, error)
	ListQuarantined(ctx context.Context) ([]string, error)
	SetQuarantine(ctx context.Context, resourceID string, quarantined bool, auditID string, reason string) error
	AppendTelemetryLog(ctx context.Context, entry TelemetryLog) error
	QueryLogs(ctx context.Context, limit int) ([]TelemetryLog, error)
	FlushTransientLogs(ctx context.Context, resetLog TelemetryLog) error
	InsertChainedAudit(ctx context.Context, rec AuditSummaryRow) (*AuditSummaryRow, error)
	GetAuditByID(ctx context.Context, auditID string) (*AuditSummaryRow, error)
	InsertAuditAuthorization(ctx context.Context, auditID string, authRec HumanAuthorizationRecord) error
	VerifyAuditChainDetailed(ctx context.Context) (*AuditVerifyChainReport, error)
	VerifyAuditChain(ctx context.Context) (bool, int, error)
	QueryRecentAudits(ctx context.Context, limit int) ([]AuditSummaryRow, error)
}

var (
	_ Backend = (*Store)(nil)
	_ Backend = (*PostgresStore)(nil)
)

// PostgresStore provides an active-active High-Availability PostgreSQL backend
// using transactional advisory locks to guarantee linear SHA-256 audit chain integrity
// across multiple concurrent triadd replicas.
type PostgresStore struct {
	db *sql.DB
}

const postgresSchemaDDL = `
CREATE TABLE IF NOT EXISTS operator_credentials (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	operator_id TEXT NOT NULL,
	salt_hex TEXT NOT NULL,
	hash_hex TEXT NOT NULL,
	claimed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_lockouts (
	operator_id TEXT PRIMARY KEY,
	failed_attempts INTEGER NOT NULL DEFAULT 0,
	locked_until_ms BIGINT NOT NULL DEFAULT 0,
	last_failed_at_ms BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS license_grants (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	token_id TEXT NOT NULL,
	tier TEXT NOT NULL,
	label TEXT NOT NULL,
	unlocked_faces_json TEXT NOT NULL,
	max_nodes INTEGER NOT NULL,
	shard_count INTEGER NOT NULL,
	mcp_enabled INTEGER NOT NULL,
	custom_audit_rules INTEGER NOT NULL,
	issuer TEXT NOT NULL,
	issued_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	signature_hex TEXT NOT NULL,
	raw_token TEXT NOT NULL,
	activated_by TEXT NOT NULL,
	activated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
	jti TEXT PRIMARY KEY,
	revoked_at BIGINT NOT NULL,
	expires_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_exp ON revoked_tokens(expires_at);

CREATE TABLE IF NOT EXISTS telemetry_logs (
	seq BIGSERIAL PRIMARY KEY,
	id TEXT NOT NULL UNIQUE,
	timestamp TEXT NOT NULL,
	type TEXT NOT NULL CHECK (type IN ('info', 'success', 'failed', 'expired', 'system', 'warn')),
	operation TEXT NOT NULL,
	key TEXT NOT NULL,
	latency DOUBLE PRECISION,
	strategy TEXT,
	shard_id TEXT,
	message TEXT NOT NULL,
	created_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS quarantined_resources (
	resource_id TEXT PRIMARY KEY,
	reason TEXT NOT NULL,
	audit_id TEXT NOT NULL,
	quarantined_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_ledger (
	seq BIGSERIAL PRIMARY KEY,
	id TEXT NOT NULL UNIQUE,
	timestamp TEXT NOT NULL,
	target_resource TEXT NOT NULL,
	dag_root_hash TEXT NOT NULL,
	prev_audit_sha256 TEXT NOT NULL,
	ground_truth_sha256 TEXT NOT NULL,
	verdict TEXT NOT NULL,
	consensus_score DOUBLE PRECISION NOT NULL,
	ism_profile TEXT NOT NULL,
	actor_id TEXT NOT NULL,
	opinions_json TEXT NOT NULL,
	applied_thresholds_json TEXT NOT NULL,
	audit_flow_logs_json TEXT NOT NULL,
	ai_guardrails_json TEXT NOT NULL,
	human_authorization_json TEXT,
	created_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_authorizations (
	audit_id TEXT PRIMARY KEY REFERENCES audit_ledger(id),
	decision TEXT NOT NULL CHECK (decision IN ('APPROVE_OVERRIDE', 'CONFIRM_BLOCK')),
	operator_id TEXT NOT NULL,
	justification TEXT NOT NULL,
	confirm_resource_id TEXT,
	authorized_at TEXT NOT NULL,
	authorization_sha256 TEXT NOT NULL,
	kms_hmac_hex TEXT,
	created_at BIGINT NOT NULL
);
`

func ValidatePostgresURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("PostgreSQL URL is empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid PostgreSQL URL: %w", err)
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return fmt.Errorf("unsupported PostgreSQL URL scheme %q (expected postgres:// or postgresql://)", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("PostgreSQL URL missing host")
	}
	return nil
}

func OpenPostgres(ctx context.Context, dbURL string) (*PostgresStore, error) {
	if err := ValidatePostgresURL(dbURL); err != nil {
		return nil, err
	}
	sqlDB, err := sql.Open("pgx", strings.TrimSpace(dbURL))
	if err != nil {
		return nil, err
	}
	sqlDB.SetMaxOpenConns(20)
	sqlDB.SetMaxIdleConns(5)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := sqlDB.PingContext(pingCtx); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("PostgreSQL fail-closed PING failed: %w", err)
	}

	store := &PostgresStore{db: sqlDB}
	if err := store.initSchema(pingCtx); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("PostgreSQL schema init failed: %w", err)
	}
	return store, nil
}

func (s *PostgresStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *PostgresStore) initSchema(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, postgresSchemaDDL)
	return err
}

func (s *PostgresStore) VerifyHealth(ctx context.Context) (*HealthSummary, error) {
	if s == nil || s.db == nil {
		return &HealthSummary{Engine: "postgres-ha", Status: "error", IntegrityCheck: "unavailable"}, errors.New("postgres store unavailable")
	}
	if err := s.db.PingContext(ctx); err != nil {
		return &HealthSummary{Engine: "postgres-ha", Status: "error", IntegrityCheck: err.Error()}, err
	}
	sum := &HealthSummary{
		Engine:         "postgres-ha",
		Status:         "ok",
		IntegrityCheck: "ok",
		JournalMode:    "mvcc-wal",
	}
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM quarantined_resources").Scan(&sum.QuarantinedResources)
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_ledger").Scan(&sum.AuditLedgerCount)
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_authorizations").Scan(&sum.AuditAuthorizations)
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM license_grants").Scan(&sum.LicenseGrantsCount)
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM revoked_tokens").Scan(&sum.RevokedTokensCount)
	return sum, nil
}

func (s *PostgresStore) GetOperatorCredential(ctx context.Context) (*OperatorCredential, error) {
	var c OperatorCredential
	err := s.db.QueryRowContext(ctx, "SELECT operator_id, salt_hex, hash_hex, claimed_at FROM operator_credentials WHERE id = 1").
		Scan(&c.OperatorID, &c.SaltHex, &c.HashHex, &c.ClaimedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *PostgresStore) ClaimInitialOperator(ctx context.Context, cred OperatorCredential) (bool, error) {
	res, err := s.db.ExecContext(
		ctx,
		`INSERT INTO operator_credentials (id, operator_id, salt_hex, hash_hex, claimed_at)
		 VALUES (1, $1, $2, $3, $4)
		 ON CONFLICT (id) DO NOTHING`,
		cred.OperatorID, cred.SaltHex, cred.HashHex, cred.ClaimedAt,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *PostgresStore) GetAuthLockout(ctx context.Context, operatorID string) (*AuthLockoutRecord, error) {
	key := strings.ToLower(strings.TrimSpace(operatorID))
	var rec AuthLockoutRecord
	err := s.db.QueryRowContext(
		ctx,
		"SELECT operator_id, failed_attempts, locked_until_ms, last_failed_at_ms FROM auth_lockouts WHERE operator_id = $1",
		key,
	).Scan(&rec.OperatorID, &rec.FailedAttempts, &rec.LockedUntilMs, &rec.LastFailedAtMs)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *PostgresStore) RecordAuthFailure(ctx context.Context, operatorID string, maxAttempts int, lockoutMs int64, nowMs int64) (*AuthLockoutRecord, error) {
	key := strings.ToLower(strings.TrimSpace(operatorID))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var attempts int
	var lockedUntil int64
	err = tx.QueryRowContext(ctx, "SELECT failed_attempts, locked_until_ms FROM auth_lockouts WHERE operator_id = $1 FOR UPDATE", key).
		Scan(&attempts, &lockedUntil)
	if err == sql.ErrNoRows {
		attempts = 0
		lockedUntil = 0
	} else if err != nil {
		return nil, err
	}
	if lockedUntil > 0 && nowMs >= lockedUntil {
		attempts = 0
		lockedUntil = 0
	}
	attempts++
	if attempts >= maxAttempts {
		lockedUntil = nowMs + lockoutMs
	}
	_, err = tx.ExecContext(
		ctx,
		`INSERT INTO auth_lockouts (operator_id, failed_attempts, locked_until_ms, last_failed_at_ms)
		 VALUES ($1, $2, $3, $4)
		 ON CONFLICT (operator_id) DO UPDATE SET
		   failed_attempts = EXCLUDED.failed_attempts,
		   locked_until_ms = EXCLUDED.locked_until_ms,
		   last_failed_at_ms = EXCLUDED.last_failed_at_ms`,
		key, attempts, lockedUntil, nowMs,
	)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &AuthLockoutRecord{
		OperatorID:     key,
		FailedAttempts: attempts,
		LockedUntilMs:  lockedUntil,
		LastFailedAtMs: nowMs,
	}, nil
}

func (s *PostgresStore) ClearAuthLockout(ctx context.Context, operatorID string) {
	key := strings.ToLower(strings.TrimSpace(operatorID))
	_, _ = s.db.ExecContext(ctx, "DELETE FROM auth_lockouts WHERE operator_id = $1", key)
}

func (s *PostgresStore) SaveLicenseGrant(ctx context.Context, g LicenseGrant) error {
	facesBytes, _ := json.Marshal(g.UnlockedFaces)
	mcpInt := 0
	if g.McpEnabled {
		mcpInt = 1
	}
	customInt := 0
	if g.CustomAuditRules {
		customInt = 1
	}
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO license_grants (
			id, token_id, tier, label, unlocked_faces_json, max_nodes, shard_count,
			mcp_enabled, custom_audit_rules, issuer, issued_at, expires_at,
			signature_hex, raw_token, activated_by, activated_at
		) VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
		ON CONFLICT (id) DO UPDATE SET
			token_id = EXCLUDED.token_id,
			tier = EXCLUDED.tier,
			label = EXCLUDED.label,
			unlocked_faces_json = EXCLUDED.unlocked_faces_json,
			max_nodes = EXCLUDED.max_nodes,
			shard_count = EXCLUDED.shard_count,
			mcp_enabled = EXCLUDED.mcp_enabled,
			custom_audit_rules = EXCLUDED.custom_audit_rules,
			issuer = EXCLUDED.issuer,
			issued_at = EXCLUDED.issued_at,
			expires_at = EXCLUDED.expires_at,
			signature_hex = EXCLUDED.signature_hex,
			raw_token = EXCLUDED.raw_token,
			activated_by = EXCLUDED.activated_by,
			activated_at = EXCLUDED.activated_at`,
		g.TokenID, g.Tier, g.Label, string(facesBytes), g.MaxNodes, g.ShardCount,
		mcpInt, customInt, g.Issuer, g.IssuedAt, g.ExpiresAt,
		g.SignatureHex, g.RawToken, g.ActivatedBy, g.ActivatedAt,
	)
	return err
}

func (s *PostgresStore) GetLicenseGrant(ctx context.Context) (*LicenseGrant, error) {
	var g LicenseGrant
	var facesJSON string
	var mcpInt, customInt int
	err := s.db.QueryRowContext(
		ctx,
		`SELECT token_id, tier, label, unlocked_faces_json, max_nodes, shard_count,
		        mcp_enabled, custom_audit_rules, issuer, issued_at, expires_at,
		        signature_hex, raw_token, activated_by, activated_at
		 FROM license_grants WHERE id = 1`,
	).Scan(
		&g.TokenID, &g.Tier, &g.Label, &facesJSON, &g.MaxNodes, &g.ShardCount,
		&mcpInt, &customInt, &g.Issuer, &g.IssuedAt, &g.ExpiresAt,
		&g.SignatureHex, &g.RawToken, &g.ActivatedBy, &g.ActivatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(facesJSON), &g.UnlockedFaces)
	g.McpEnabled = mcpInt != 0
	g.CustomAuditRules = customInt != 0
	return &g, nil
}

func (s *PostgresStore) IsTokenRevoked(ctx context.Context, jti string) (bool, error) {
	var exp int64
	err := s.db.QueryRowContext(ctx, "SELECT expires_at FROM revoked_tokens WHERE jti = $1", jti).Scan(&exp)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	return true, nil
}

func (s *PostgresStore) RevokeToken(ctx context.Context, jti string, expiresAtMs int64) error {
	now := time.Now().UnixMilli()
	_, _ = s.db.ExecContext(ctx, "DELETE FROM revoked_tokens WHERE expires_at < $1", now)
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO revoked_tokens (jti, revoked_at, expires_at) VALUES ($1, $2, $3)
		 ON CONFLICT (jti) DO UPDATE SET revoked_at = EXCLUDED.revoked_at, expires_at = EXCLUDED.expires_at`,
		jti, now, expiresAtMs,
	)
	return err
}

func (s *PostgresStore) IsResourceQuarantined(ctx context.Context, resourceID string) (bool, string, error) {
	var reason string
	err := s.db.QueryRowContext(ctx, "SELECT reason FROM quarantined_resources WHERE resource_id = $1", resourceID).Scan(&reason)
	if err == sql.ErrNoRows {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	return true, reason, nil
}

func (s *PostgresStore) ListQuarantined(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT resource_id FROM quarantined_resources ORDER BY resource_id ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

func (s *PostgresStore) SetQuarantine(ctx context.Context, resourceID string, quarantined bool, auditID string, reason string) error {
	if !quarantined {
		_, err := s.db.ExecContext(ctx, "DELETE FROM quarantined_resources WHERE resource_id = $1", resourceID)
		return err
	}
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO quarantined_resources (resource_id, reason, audit_id, quarantined_at)
		 VALUES ($1, $2, $3, $4)
		 ON CONFLICT (resource_id) DO UPDATE SET
		   reason = EXCLUDED.reason,
		   audit_id = EXCLUDED.audit_id,
		   quarantined_at = EXCLUDED.quarantined_at`,
		resourceID, reason, auditID, time.Now().UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (s *PostgresStore) AppendTelemetryLog(ctx context.Context, entry TelemetryLog) error {
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO telemetry_logs (id, timestamp, type, operation, key, latency, strategy, shard_id, message, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		 ON CONFLICT (id) DO NOTHING`,
		entry.ID, entry.Timestamp, entry.Type, entry.Operation, entry.Key,
		entry.Latency, entry.Strategy, entry.ShardID, entry.Message, time.Now().UnixMilli(),
	)
	return err
}

func (s *PostgresStore) QueryLogs(ctx context.Context, limit int) ([]TelemetryLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, timestamp, type, operation, key, latency, strategy, shard_id, message
		 FROM telemetry_logs ORDER BY seq DESC LIMIT $1`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TelemetryLog, 0, limit)
	for rows.Next() {
		var l TelemetryLog
		var lat sql.NullFloat64
		var strat, shard sql.NullString
		if err := rows.Scan(&l.ID, &l.Timestamp, &l.Type, &l.Operation, &l.Key, &lat, &strat, &shard, &l.Message); err == nil {
			if lat.Valid {
				v := lat.Float64
				l.Latency = &v
			}
			l.Strategy = strat.String
			l.ShardID = shard.String
			out = append(out, l)
		}
	}
	return out, rows.Err()
}

func (s *PostgresStore) FlushTransientLogs(ctx context.Context, resetLog TelemetryLog) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM telemetry_logs"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO telemetry_logs (id, timestamp, type, operation, key, latency, strategy, shard_id, message, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		resetLog.ID, resetLog.Timestamp, resetLog.Type, resetLog.Operation, resetLog.Key,
		resetLog.Latency, resetLog.Strategy, resetLog.ShardID, resetLog.Message, time.Now().UnixMilli(),
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *PostgresStore) InsertChainedAudit(ctx context.Context, rec AuditSummaryRow) (*AuditSummaryRow, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// Serialize chained audit inserts across all active-active replicas in the cluster.
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", pgAuditChainAdvisoryLockKey); err != nil {
		return nil, err
	}

	var latest sql.NullString
	err = tx.QueryRowContext(ctx, "SELECT ground_truth_sha256 FROM audit_ledger ORDER BY seq DESC LIMIT 1").Scan(&latest)
	prevHash := AuditGenesisHash
	if err == nil && latest.Valid && latest.String != "" {
		prevHash = latest.String
	} else if err != nil && err != sql.ErrNoRows {
		return nil, err
	}

	preimageParts := make([]string, 0, len(rec.AuditFlowLogs))
	for _, fl := range rec.AuditFlowLogs {
		preimageParts = append(preimageParts, fl.EntrySha256)
	}
	truthHash := ComputeChainedAuditDigest(
		rec.ID, prevHash, rec.TargetResource, rec.IsmProfile, rec.DagRootHash,
		strings.Join(preimageParts, ":"), rec.ActorID, rec.Verdict,
	)

	rec.PrevAuditSha256 = prevHash
	rec.GroundTruthSha256 = truthHash

	opJSON := string(rec.Opinions)
	if opJSON == "" {
		opJSON = "[]"
	}
	threshJSON := string(rec.AppliedThresholds)
	if threshJSON == "" {
		threshJSON = "{}"
	}
	flowBytes, _ := json.Marshal(rec.AuditFlowLogs)
	if len(rec.AuditFlowLogs) == 0 {
		flowBytes = []byte("[]")
	}
	guardJSON := string(rec.AiGuardrails)
	if guardJSON == "" {
		guardJSON = "{}"
	}

	err = tx.QueryRowContext(
		ctx,
		`INSERT INTO audit_ledger (
			id, timestamp, target_resource, dag_root_hash, prev_audit_sha256, ground_truth_sha256,
			verdict, consensus_score, ism_profile, actor_id, opinions_json, applied_thresholds_json,
			audit_flow_logs_json, ai_guardrails_json, human_authorization_json, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NULL, $15)
		RETURNING seq`,
		rec.ID, rec.Timestamp, rec.TargetResource, rec.DagRootHash, prevHash, truthHash,
		rec.Verdict, rec.ConsensusScore, rec.IsmProfile, rec.ActorID, opJSON, threshJSON,
		string(flowBytes), guardJSON, time.Now().UnixMilli(),
	).Scan(&rec.Seq)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *PostgresStore) GetAuditByID(ctx context.Context, auditID string) (*AuditSummaryRow, error) {
	var r AuditSummaryRow
	var opJSON, threshJSON, flowJSON, guardJSON string
	var authJSON sql.NullString
	err := s.db.QueryRowContext(
		ctx,
		`SELECT seq, id, timestamp, target_resource, dag_root_hash, prev_audit_sha256, ground_truth_sha256,
		        verdict, consensus_score, ism_profile, actor_id, opinions_json, applied_thresholds_json,
		        audit_flow_logs_json, ai_guardrails_json, human_authorization_json
		 FROM audit_ledger WHERE id = $1`,
		auditID,
	).Scan(
		&r.Seq, &r.ID, &r.Timestamp, &r.TargetResource, &r.DagRootHash, &r.PrevAuditSha256, &r.GroundTruthSha256,
		&r.Verdict, &r.ConsensusScore, &r.IsmProfile, &r.ActorID, &opJSON, &threshJSON,
		&flowJSON, &guardJSON, &authJSON,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Opinions = json.RawMessage(opJSON)
	r.AppliedThresholds = json.RawMessage(threshJSON)
	_ = json.Unmarshal([]byte(flowJSON), &r.AuditFlowLogs)
	r.AiGuardrails = json.RawMessage(guardJSON)
	if authJSON.Valid && authJSON.String != "" {
		var ha HumanAuthorizationRecord
		if json.Unmarshal([]byte(authJSON.String), &ha) == nil {
			r.HumanAuthorization = &ha
		}
	}
	return &r, nil
}

func (s *PostgresStore) InsertAuditAuthorization(ctx context.Context, auditID string, authRec HumanAuthorizationRecord) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var existing int
	err = tx.QueryRowContext(ctx, "SELECT 1 FROM audit_authorizations WHERE audit_id = $1 FOR UPDATE", auditID).Scan(&existing)
	if err == nil {
		return ErrAuditAuthConflict
	} else if err != sql.ErrNoRows {
		return err
	}

	var confirmPtr, hmacPtr any
	if authRec.ConfirmResourceID != "" {
		confirmPtr = authRec.ConfirmResourceID
	}
	if authRec.KmsHmacHex != "" {
		hmacPtr = authRec.KmsHmacHex
	}

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO audit_authorizations (
			audit_id, decision, operator_id, justification, confirm_resource_id,
			authorized_at, authorization_sha256, kms_hmac_hex, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		auditID, authRec.Decision, authRec.OperatorID, authRec.Justification, confirmPtr,
		authRec.AuthorizedAt, authRec.AuthorizationSha256, hmacPtr, time.Now().UnixMilli(),
	); err != nil {
		return ErrAuditAuthConflict
	}

	authBytes, _ := json.Marshal(authRec)
	res, err := tx.ExecContext(
		ctx,
		"UPDATE audit_ledger SET human_authorization_json = $1 WHERE id = $2 AND human_authorization_json IS NULL",
		string(authBytes), auditID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrAuditAuthConflict
	}
	return tx.Commit()
}

func (s *PostgresStore) VerifyAuditChainDetailed(ctx context.Context) (*AuditVerifyChainReport, error) {
	expectedPrev := AuditGenesisHash
	headHash := AuditGenesisHash
	totalChecked := 0
	var lastSeq int64 = 0
	const batchSize = 500

	for {
		rows, err := s.db.QueryContext(
			ctx,
			`SELECT seq, id, target_resource, ism_profile, dag_root_hash, prev_audit_sha256,
			        ground_truth_sha256, audit_flow_logs_json, actor_id, verdict
			 FROM audit_ledger WHERE seq > $1 ORDER BY seq ASC LIMIT $2`,
			lastSeq, batchSize,
		)
		if err != nil {
			return nil, err
		}

		batchCount := 0
		for rows.Next() {
			batchCount++
			var seq int64
			var id, targetRes, ismProf, dagRoot, prevSha, truthSha, flowJSON, actorID, verdict string
			if err := rows.Scan(&seq, &id, &targetRes, &ismProf, &dagRoot, &prevSha, &truthSha, &flowJSON, &actorID, &verdict); err != nil {
				rows.Close()
				return nil, err
			}
			lastSeq = seq
			totalChecked++

			if prevSha != expectedPrev {
				rows.Close()
				return &AuditVerifyChainReport{
					Valid:         false,
					TotalChecked:  totalChecked,
					FirstBrokenID: id,
					Reason:        "prev_audit_sha256 linkage mismatch",
					GenesisHash:   AuditGenesisHash,
					HeadHash:      headHash,
					VerifiedAt:    time.Now().UTC().Format(time.RFC3339Nano),
				}, nil
			}
			var flowLogs []AuditFlowLogNode
			_ = json.Unmarshal([]byte(flowJSON), &flowLogs)
			parts := make([]string, 0, len(flowLogs))
			for _, fl := range flowLogs {
				parts = append(parts, fl.EntrySha256)
			}
			recomputed := ComputeChainedAuditDigest(id, prevSha, targetRes, ismProf, dagRoot, strings.Join(parts, ":"), actorID, verdict)
			if recomputed != truthSha {
				rows.Close()
				return &AuditVerifyChainReport{
					Valid:         false,
					TotalChecked:  totalChecked,
					FirstBrokenID: id,
					Reason:        "ground_truth_sha256 digest mismatch (possible tampering)",
					GenesisHash:   AuditGenesisHash,
					HeadHash:      headHash,
					VerifiedAt:    time.Now().UTC().Format(time.RFC3339Nano),
				}, nil
			}
			expectedPrev = truthSha
			headHash = truthSha
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
		if batchCount < batchSize {
			break
		}
	}

	return &AuditVerifyChainReport{
		Valid:        true,
		TotalChecked: totalChecked,
		GenesisHash:  AuditGenesisHash,
		HeadHash:     headHash,
		VerifiedAt:   time.Now().UTC().Format(time.RFC3339Nano),
	}, nil
}

func (s *PostgresStore) VerifyAuditChain(ctx context.Context) (bool, int, error) {
	rep, err := s.VerifyAuditChainDetailed(ctx)
	if err != nil {
		return false, 0, err
	}
	return rep.Valid, rep.TotalChecked, nil
}

func (s *PostgresStore) QueryRecentAudits(ctx context.Context, limit int) ([]AuditSummaryRow, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT seq, id, timestamp, target_resource, dag_root_hash, prev_audit_sha256, ground_truth_sha256,
		        verdict, consensus_score, ism_profile, actor_id, opinions_json, applied_thresholds_json,
		        audit_flow_logs_json, ai_guardrails_json, human_authorization_json
		 FROM audit_ledger ORDER BY seq DESC LIMIT $1`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AuditSummaryRow, 0, limit)
	for rows.Next() {
		var r AuditSummaryRow
		var opJSON, threshJSON, flowJSON, guardJSON string
		var authJSON sql.NullString
		if err := rows.Scan(
			&r.Seq, &r.ID, &r.Timestamp, &r.TargetResource, &r.DagRootHash, &r.PrevAuditSha256, &r.GroundTruthSha256,
			&r.Verdict, &r.ConsensusScore, &r.IsmProfile, &r.ActorID, &opJSON, &threshJSON,
			&flowJSON, &guardJSON, &authJSON,
		); err == nil {
			r.Opinions = json.RawMessage(opJSON)
			r.AppliedThresholds = json.RawMessage(threshJSON)
			_ = json.Unmarshal([]byte(flowJSON), &r.AuditFlowLogs)
			r.AiGuardrails = json.RawMessage(guardJSON)
			if authJSON.Valid && authJSON.String != "" {
				var ha HumanAuthorizationRecord
				if json.Unmarshal([]byte(authJSON.String), &ha) == nil {
					r.HumanAuthorization = &ha
				}
			}
			out = append(out, r)
		}
	}
	return out, rows.Err()
}
