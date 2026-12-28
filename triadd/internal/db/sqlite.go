package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var (
	AuditGenesisHash = func() string {
		sum := sha256.Sum256([]byte("triad-veklom-audit-genesis-2026-09-4"))
		return hex.EncodeToString(sum[:])
	}()

	ErrAuditNotFound     = errors.New("audit record not found")
	ErrAuditAuthConflict = errors.New("audit already has an immutable human authorization decision")

	reSafeDbName = regexp.MustCompile(`[^a-zA-Z0-9._-]`)
)

type Store struct {
	db   *sql.DB
	path string
}

type HealthSummary struct {
	Engine               string `json:"engine"`
	Status               string `json:"status"`
	IntegrityCheck       string `json:"integrityCheck"`
	JournalMode          string `json:"journalMode"`
	QuarantinedResources int    `json:"quarantinedResources"`
	AuditLedgerCount     int    `json:"auditLedgerCount"`
	AuditAuthorizations  int    `json:"auditAuthorizations"`
	LicenseGrantsCount   int    `json:"licenseGrantsCount"`
	RevokedTokensCount   int    `json:"revokedTokensCount"`
}

type AuditFlowLogNode struct {
	ID          string   `json:"id"`
	Timestamp   string   `json:"timestamp"`
	Operation   string   `json:"operation"`
	Key         string   `json:"key"`
	LatencyMs   *float64 `json:"latencyMs,omitempty"`
	Type        string   `json:"type"`
	EntrySha256 string   `json:"entrySha256"`
}

type HumanAuthorizationRecord struct {
	Decision            string `json:"decision"`
	OperatorID          string `json:"operatorId"`
	Justification       string `json:"justification"`
	AuthorizedAt        string `json:"authorizedAt"`
	AuthorizationSha256 string `json:"authorizationSha256"`
	ConfirmResourceID   string `json:"confirmResourceId,omitempty"`
	KmsHmacHex          string `json:"kmsHmacHex,omitempty"`
}

type AuditSummaryRow struct {
	Seq                int64                     `json:"seq"`
	ID                 string                    `json:"id"`
	Timestamp          string                    `json:"timestamp"`
	TargetResource     string                    `json:"targetResource"`
	DagRootHash        string                    `json:"dagRootHash"`
	PrevAuditSha256    string                    `json:"prevAuditSha256"`
	GroundTruthSha256  string                    `json:"groundTruthSha256"`
	Verdict            string                    `json:"verdict"`
	ConsensusScore     float64                   `json:"consensusScore"`
	IsmProfile         string                    `json:"ismProfile"`
	ActorID            string                    `json:"actorId"`
	Opinions           json.RawMessage           `json:"opinions,omitempty"`
	AppliedThresholds  json.RawMessage           `json:"appliedThresholds,omitempty"`
	AuditFlowLogs      []AuditFlowLogNode        `json:"auditFlowLogs,omitempty"`
	AiGuardrails       json.RawMessage           `json:"aiGuardrails,omitempty"`
	HumanAuthorization *HumanAuthorizationRecord `json:"humanAuthorization,omitempty"`
}

type AuditVerifyChainReport struct {
	Valid         bool   `json:"valid"`
	TotalChecked  int    `json:"totalChecked"`
	FirstBrokenID string `json:"firstBrokenId,omitempty"`
	Reason        string `json:"reason,omitempty"`
	GenesisHash   string `json:"genesisHash"`
	HeadHash      string `json:"headHash"`
	VerifiedAt    string `json:"verifiedAt"`
}

type OperatorCredential struct {
	OperatorID string `json:"operatorId"`
	SaltHex    string `json:"saltHex"`
	HashHex    string `json:"hashHex"`
	ClaimedAt  string `json:"claimedAt"`
}

type AuthLockoutRecord struct {
	OperatorID     string
	FailedAttempts int
	LockedUntilMs  int64
	LastFailedAtMs int64
}

type LicenseGrant struct {
	TokenID          string   `json:"tokenId"`
	Tier             string   `json:"tier"`
	Label            string   `json:"label"`
	UnlockedFaces    []string `json:"unlockedFaces"`
	MaxNodes         int      `json:"maxNodes"`
	ShardCount       int      `json:"shardCount"`
	McpEnabled       bool     `json:"mcpEnabled"`
	CustomAuditRules bool     `json:"customAuditRules"`
	Issuer           string   `json:"issuer"`
	IssuedAt         string   `json:"issuedAt"`
	ExpiresAt        string   `json:"expiresAt"`
	SignatureHex     string   `json:"signatureHex"`
	RawToken         string   `json:"rawToken"`
	ActivatedBy      string   `json:"activatedBy"`
	ActivatedAt      string   `json:"activatedAt"`
}

type TelemetryLog struct {
	ID        string   `json:"id"`
	Timestamp string   `json:"timestamp"`
	Type      string   `json:"type"`
	Operation string   `json:"operation"`
	Key       string   `json:"key"`
	Latency   *float64 `json:"latency,omitempty"`
	Strategy  string   `json:"strategy,omitempty"`
	ShardID   string   `json:"shardId,omitempty"`
	Message   string   `json:"message"`
}

func Sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func ComputeChainedAuditDigest(id, prevAuditSha256, targetResource, ismProfile, dagRootHash, logChainPreimage, actorID, verdict string) string {
	preimage := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s",
		id, prevAuditSha256, targetResource, ismProfile, dagRootHash, logChainPreimage, actorID, verdict)
	return Sha256Hex(preimage)
}

func ComputeAuthorizationDigest(groundTruthSha256, decision, operatorID, justification, authorizedAt string) string {
	preimage := fmt.Sprintf("%s|%s|%s|%s|%s",
		groundTruthSha256, decision, operatorID, justification, authorizedAt)
	return Sha256Hex(preimage)
}

func ResolveSafeDBPath() (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	dataDir := filepath.Join(cwd, "data")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return "", err
	}
	rawName := strings.TrimSpace(os.Getenv("TRIAD_DB_FILENAME"))
	if rawName == "" {
		rawName = "triad_engine.db"
	}
	safeName := reSafeDbName.ReplaceAllString(rawName, "_")
	if safeName == "" || safeName == "." || safeName == ".." {
		safeName = "triad_engine.db"
	}
	resolved := filepath.Join(dataDir, safeName)
	absData, err := filepath.Abs(dataDir)
	if err != nil {
		return "", err
	}
	absResolved, err := filepath.Abs(resolved)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(absResolved, absData+string(filepath.Separator)) {
		return "", fmt.Errorf("database path escaped confined data directory")
	}
	return absResolved, nil
}

func Open(dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		var err error
		dbPath, err = ResolveSafeDBPath()
		if err != nil {
			return nil, err
		}
	}

	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)", dbPath)
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	sqlDB.SetMaxOpenConns(4)
	sqlDB.SetMaxIdleConns(2)

	store := &Store{db: sqlDB, path: dbPath}
	if err := store.initSchema(context.Background()); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) initSchema(ctx context.Context) error {
	const schema = `
	PRAGMA journal_mode = WAL;
	PRAGMA synchronous = NORMAL;
	PRAGMA foreign_keys = ON;
	PRAGMA busy_timeout = 5000;

	CREATE TABLE IF NOT EXISTS operator_credentials (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		operator_id TEXT NOT NULL,
		salt_hex TEXT NOT NULL,
		hash_hex TEXT NOT NULL,
		claimed_at TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS revoked_tokens (
		jti TEXT PRIMARY KEY,
		revoked_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_revoked_tokens_exp ON revoked_tokens(expires_at);

	CREATE TABLE IF NOT EXISTS telemetry_logs (
		seq INTEGER PRIMARY KEY AUTOINCREMENT,
		id TEXT NOT NULL UNIQUE,
		timestamp TEXT NOT NULL,
		type TEXT NOT NULL CHECK (type IN ('info', 'success', 'failed', 'expired', 'system', 'warn')),
		operation TEXT NOT NULL,
		key TEXT NOT NULL,
		latency REAL,
		strategy TEXT,
		shard_id TEXT,
		message TEXT NOT NULL,
		created_at INTEGER NOT NULL
	);

	CREATE TABLE IF NOT EXISTS quarantined_resources (
		resource_id TEXT PRIMARY KEY,
		reason TEXT NOT NULL,
		audit_id TEXT,
		quarantined_at TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS audit_ledger (
		seq INTEGER PRIMARY KEY AUTOINCREMENT,
		id TEXT NOT NULL UNIQUE,
		timestamp TEXT NOT NULL,
		target_resource TEXT NOT NULL,
		dag_root_hash TEXT NOT NULL,
		prev_audit_sha256 TEXT NOT NULL,
		ground_truth_sha256 TEXT NOT NULL UNIQUE,
		verdict TEXT NOT NULL CHECK (verdict IN ('APPROVED', 'QUARANTINED', 'REJECTED')),
		consensus_score REAL NOT NULL,
		ism_profile TEXT NOT NULL CHECK (ism_profile IN ('STANDARD', 'ISM_SECRET', 'ISM_TOP_SECRET')),
		actor_id TEXT NOT NULL,
		opinions_json TEXT NOT NULL,
		applied_thresholds_json TEXT NOT NULL,
		audit_flow_logs_json TEXT NOT NULL,
		ai_guardrails_json TEXT NOT NULL,
		human_authorization_json TEXT,
		created_at INTEGER NOT NULL
	);
	CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_prev_sha ON audit_ledger(prev_audit_sha256);

	CREATE TABLE IF NOT EXISTS license_grants (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		token_id TEXT NOT NULL UNIQUE,
		tier TEXT NOT NULL CHECK (tier IN ('unprovisioned', 'developer_free', 'modular_pro', 'all_access_scale', 'enterprise')),
		label TEXT NOT NULL,
		unlocked_faces_json TEXT NOT NULL,
		max_nodes INTEGER NOT NULL,
		shard_count INTEGER NOT NULL,
		mcp_enabled INTEGER NOT NULL CHECK (mcp_enabled IN (0, 1)),
		custom_audit_rules INTEGER NOT NULL CHECK (custom_audit_rules IN (0, 1)),
		issuer TEXT NOT NULL,
		issued_at TEXT NOT NULL,
		expires_at TEXT NOT NULL,
		signature_hex TEXT NOT NULL,
		raw_token TEXT NOT NULL,
		activated_by TEXT NOT NULL,
		activated_at TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS audit_authorizations (
		seq INTEGER PRIMARY KEY AUTOINCREMENT,
		audit_id TEXT NOT NULL UNIQUE,
		decision TEXT NOT NULL CHECK (decision IN ('APPROVE_OVERRIDE', 'CONFIRM_BLOCK')),
		operator_id TEXT NOT NULL,
		justification TEXT NOT NULL,
		confirm_resource_id TEXT,
		authorized_at TEXT NOT NULL,
		authorization_sha256 TEXT NOT NULL UNIQUE,
		kms_hmac_hex TEXT,
		created_at INTEGER NOT NULL,
		FOREIGN KEY (audit_id) REFERENCES audit_ledger(id)
	);

	CREATE TABLE IF NOT EXISTS auth_lockout (
		operator_id TEXT PRIMARY KEY,
		failed_attempts INTEGER NOT NULL DEFAULT 0,
		locked_until_ms INTEGER NOT NULL DEFAULT 0,
		last_failed_at_ms INTEGER NOT NULL DEFAULT 0,
		updated_at TEXT NOT NULL
	);
	`
	_, err := s.db.ExecContext(ctx, schema)
	return err
}

func (s *Store) VerifyHealth(ctx context.Context) (*HealthSummary, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("sqlite store not initialized")
	}
	var integrity string
	if err := s.db.QueryRowContext(ctx, "PRAGMA integrity_check(10)").Scan(&integrity); err != nil {
		return nil, err
	}
	var journalMode string
	_ = s.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode)

	count := func(table string) int {
		var c int
		_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&c)
		return c
	}

	status := "ok"
	if !strings.EqualFold(integrity, "ok") {
		status = "degraded"
	}

	return &HealthSummary{
		Engine:               "sqlite-wal",
		Status:               status,
		IntegrityCheck:       integrity,
		JournalMode:          journalMode,
		QuarantinedResources: count("quarantined_resources"),
		AuditLedgerCount:     count("audit_ledger"),
		AuditAuthorizations:  count("audit_authorizations"),
		LicenseGrantsCount:   count("license_grants"),
		RevokedTokensCount:   count("revoked_tokens"),
	}, nil
}

func (s *Store) GetOperatorCredential(ctx context.Context) (*OperatorCredential, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("sqlite store unavailable")
	}
	var c OperatorCredential
	err := s.db.QueryRowContext(
		ctx,
		"SELECT operator_id, salt_hex, hash_hex, claimed_at FROM operator_credentials WHERE id = 1",
	).Scan(&c.OperatorID, &c.SaltHex, &c.HashHex, &c.ClaimedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) ClaimInitialOperator(ctx context.Context, cred OperatorCredential) (bool, error) {
	if s == nil || s.db == nil {
		return false, fmt.Errorf("sqlite store unavailable")
	}
	res, err := s.db.ExecContext(
		ctx,
		`INSERT INTO operator_credentials (id, operator_id, salt_hex, hash_hex, claimed_at)
		 VALUES (1, ?, ?, ?, ?)
		 ON CONFLICT(id) DO NOTHING`,
		cred.OperatorID, cred.SaltHex, cred.HashHex, cred.ClaimedAt,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *Store) GetAuthLockout(ctx context.Context, operatorID string) (*AuthLockoutRecord, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	var rec AuthLockoutRecord
	err := s.db.QueryRowContext(
		ctx,
		"SELECT operator_id, failed_attempts, locked_until_ms, last_failed_at_ms FROM auth_lockout WHERE operator_id = ?",
		operatorID,
	).Scan(&rec.OperatorID, &rec.FailedAttempts, &rec.LockedUntilMs, &rec.LastFailedAtMs)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) RecordAuthFailure(ctx context.Context, operatorID string, maxAttempts int, lockoutMs int64, nowMs int64) (*AuthLockoutRecord, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("sqlite store unavailable")
	}
	existing, _ := s.GetAuthLockout(ctx, operatorID)
	attempts := 1
	var lockedUntil int64
	if existing != nil {
		if existing.LockedUntilMs > 0 && nowMs >= existing.LockedUntilMs {
			attempts = 1
		} else {
			attempts = existing.FailedAttempts + 1
		}
	}
	if attempts >= maxAttempts {
		exp := attempts - maxAttempts
		if exp > 4 {
			exp = 4
		}
		lockedUntil = nowMs + (lockoutMs << uint(exp))
	}
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO auth_lockout (operator_id, failed_attempts, locked_until_ms, last_failed_at_ms, updated_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(operator_id) DO UPDATE SET
		   failed_attempts = excluded.failed_attempts,
		   locked_until_ms = excluded.locked_until_ms,
		   last_failed_at_ms = excluded.last_failed_at_ms,
		   updated_at = excluded.updated_at`,
		operatorID, attempts, lockedUntil, nowMs, time.Now().UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return nil, err
	}
	return &AuthLockoutRecord{
		OperatorID:     operatorID,
		FailedAttempts: attempts,
		LockedUntilMs:  lockedUntil,
		LastFailedAtMs: nowMs,
	}, nil
}

func (s *Store) ClearAuthLockout(ctx context.Context, operatorID string) {
	if s == nil || s.db == nil {
		return
	}
	_, _ = s.db.ExecContext(ctx, "DELETE FROM auth_lockout WHERE operator_id = ?", operatorID)
}

func (s *Store) SaveLicenseGrant(ctx context.Context, g LicenseGrant) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("sqlite store unavailable")
	}
	facesJSON, _ := json.Marshal(g.UnlockedFaces)
	mcpInt := 0
	if g.McpEnabled {
		mcpInt = 1
	}
	rulesInt := 0
	if g.CustomAuditRules {
		rulesInt = 1
	}
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO license_grants (
			id, token_id, tier, label, unlocked_faces_json, max_nodes, shard_count, mcp_enabled,
			custom_audit_rules, issuer, issued_at, expires_at, signature_hex, raw_token, activated_by, activated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			token_id = excluded.token_id,
			tier = excluded.tier,
			label = excluded.label,
			unlocked_faces_json = excluded.unlocked_faces_json,
			max_nodes = excluded.max_nodes,
			shard_count = excluded.shard_count,
			mcp_enabled = excluded.mcp_enabled,
			custom_audit_rules = excluded.custom_audit_rules,
			issuer = excluded.issuer,
			issued_at = excluded.issued_at,
			expires_at = excluded.expires_at,
			signature_hex = excluded.signature_hex,
			raw_token = excluded.raw_token,
			activated_by = excluded.activated_by,
			activated_at = excluded.activated_at`,
		g.TokenID, g.Tier, g.Label, string(facesJSON), g.MaxNodes, g.ShardCount, mcpInt, rulesInt,
		g.Issuer, g.IssuedAt, g.ExpiresAt, g.SignatureHex, g.RawToken, g.ActivatedBy, g.ActivatedAt,
	)
	return err
}

func (s *Store) GetLicenseGrant(ctx context.Context) (*LicenseGrant, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("sqlite store unavailable")
	}
	var g LicenseGrant
	var facesJSON string
	var mcpInt, rulesInt int
	err := s.db.QueryRowContext(
		ctx,
		`SELECT token_id, tier, label, unlocked_faces_json, max_nodes, shard_count, mcp_enabled,
		        custom_audit_rules, issuer, issued_at, expires_at, signature_hex, raw_token, activated_by, activated_at
		 FROM license_grants WHERE id = 1`,
	).Scan(
		&g.TokenID, &g.Tier, &g.Label, &facesJSON, &g.MaxNodes, &g.ShardCount, &mcpInt,
		&rulesInt, &g.Issuer, &g.IssuedAt, &g.ExpiresAt, &g.SignatureHex, &g.RawToken, &g.ActivatedBy, &g.ActivatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(facesJSON), &g.UnlockedFaces)
	g.McpEnabled = mcpInt == 1
	g.CustomAuditRules = rulesInt == 1
	return &g, nil
}

func (s *Store) IsTokenRevoked(ctx context.Context, jti string) (bool, error) {
	if s == nil || s.db == nil {
		return true, fmt.Errorf("sqlite store unavailable (fail-closed)")
	}
	var found int
	err := s.db.QueryRowContext(
		ctx,
		"SELECT 1 FROM revoked_tokens WHERE jti = ? AND expires_at > ?",
		jti,
		time.Now().UnixMilli(),
	).Scan(&found)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	return found == 1, nil
}

func (s *Store) RevokeToken(ctx context.Context, jti string, expiresAtMs int64) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("sqlite store unavailable")
	}
	now := time.Now().UnixMilli()
	if _, err := s.db.ExecContext(
		ctx,
		"INSERT OR REPLACE INTO revoked_tokens (jti, revoked_at, expires_at) VALUES (?, ?, ?)",
		jti,
		now,
		expiresAtMs,
	); err != nil {
		return err
	}
	_, _ = s.db.ExecContext(ctx, "DELETE FROM revoked_tokens WHERE expires_at <= ?", now)
	return nil
}

func (s *Store) IsResourceQuarantined(ctx context.Context, resourceID string) (bool, string, error) {
	if s == nil || s.db == nil {
		return true, "sqlite store unavailable", fmt.Errorf("sqlite store unavailable (fail-closed)")
	}
	var reason string
	err := s.db.QueryRowContext(
		ctx,
		"SELECT reason FROM quarantined_resources WHERE resource_id = ?",
		resourceID,
	).Scan(&reason)
	if err == sql.ErrNoRows {
		return false, "", nil
	}
	if err != nil {
		return true, "", err
	}
	return true, reason, nil
}

func (s *Store) ListQuarantined(ctx context.Context) ([]string, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("sqlite store unavailable")
	}
	rows, err := s.db.QueryContext(ctx, "SELECT resource_id FROM quarantined_resources ORDER BY resource_id ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) SetQuarantine(ctx context.Context, resourceID string, quarantined bool, auditID string, reason string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("sqlite store unavailable")
	}
	if quarantined {
		if strings.TrimSpace(reason) == "" {
			reason = "Audit Gate"
		}
		var auditPtr any
		if strings.TrimSpace(auditID) != "" {
			auditPtr = auditID
		}
		_, err := s.db.ExecContext(
			ctx,
			`INSERT INTO quarantined_resources (resource_id, reason, audit_id, quarantined_at)
			 VALUES (?, ?, ?, ?)
			 ON CONFLICT(resource_id) DO UPDATE SET
			   reason = excluded.reason,
			   audit_id = excluded.audit_id,
			   quarantined_at = excluded.quarantined_at`,
			resourceID,
			reason,
			auditPtr,
			time.Now().UTC().Format(time.RFC3339Nano),
		)
		return err
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM quarantined_resources WHERE resource_id = ?", resourceID)
	return err
}

func (s *Store) AppendTelemetryLog(ctx context.Context, entry TelemetryLog) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("sqlite store unavailable")
	}
	_, err := s.db.ExecContext(
		ctx,
		`INSERT OR IGNORE INTO telemetry_logs (id, timestamp, type, operation, key, latency, strategy, shard_id, message, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.ID, entry.Timestamp, entry.Type, entry.Operation, entry.Key, entry.Latency, entry.Strategy, entry.ShardID, entry.Message, time.Now().UnixMilli(),
	)
	return err
}

func (s *Store) QueryLogs(ctx context.Context, limit int) ([]TelemetryLog, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("sqlite store unavailable")
	}
	if limit <= 0 || limit > 400 {
		limit = 200
	}
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, timestamp, type, operation, key, latency, strategy, shard_id, message
		 FROM (SELECT seq, id, timestamp, type, operation, key, latency, strategy, shard_id, message FROM telemetry_logs ORDER BY seq DESC LIMIT ?)
		 ORDER BY seq ASC`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TelemetryLog, 0)
	for rows.Next() {
		var l TelemetryLog
		var lat sql.NullFloat64
		var strat, shard sql.NullString
		if err := rows.Scan(&l.ID, &l.Timestamp, &l.Type, &l.Operation, &l.Key, &lat, &strat, &shard, &l.Message); err != nil {
			return nil, err
		}
		if lat.Valid {
			v := lat.Float64
			l.Latency = &v
		}
		l.Strategy = strat.String
		l.ShardID = shard.String
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Store) FlushTransientLogs(ctx context.Context, resetLog TelemetryLog) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("sqlite store unavailable")
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM telemetry_logs"); err != nil {
		return err
	}
	return s.AppendTelemetryLog(ctx, resetLog)
}

func (s *Store) InsertChainedAudit(ctx context.Context, rec AuditSummaryRow) (*AuditSummaryRow, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("sqlite store unavailable")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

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
		rec.ID,
		prevHash,
		rec.TargetResource,
		rec.IsmProfile,
		rec.DagRootHash,
		strings.Join(preimageParts, ":"),
		rec.ActorID,
		rec.Verdict,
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

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO audit_ledger (
			id, timestamp, target_resource, dag_root_hash, prev_audit_sha256, ground_truth_sha256,
			verdict, consensus_score, ism_profile, actor_id, opinions_json, applied_thresholds_json,
			audit_flow_logs_json, ai_guardrails_json, human_authorization_json, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
		rec.ID, rec.Timestamp, rec.TargetResource, rec.DagRootHash, prevHash, truthHash,
		rec.Verdict, rec.ConsensusScore, rec.IsmProfile, rec.ActorID, opJSON, threshJSON,
		string(flowBytes), guardJSON, time.Now().UnixMilli(),
	); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) GetAuditByID(ctx context.Context, auditID string) (*AuditSummaryRow, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("sqlite store unavailable")
	}
	var r AuditSummaryRow
	var opJSON, threshJSON, flowJSON, guardJSON string
	var authJSON sql.NullString
	err := s.db.QueryRowContext(
		ctx,
		`SELECT seq, id, timestamp, target_resource, dag_root_hash, prev_audit_sha256, ground_truth_sha256,
		        verdict, consensus_score, ism_profile, actor_id, opinions_json, applied_thresholds_json,
		        audit_flow_logs_json, ai_guardrails_json, human_authorization_json
		 FROM audit_ledger WHERE id = ?`,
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

func (s *Store) InsertAuditAuthorization(ctx context.Context, auditID string, authRec HumanAuthorizationRecord) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("sqlite store unavailable")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var existing int
	err = tx.QueryRowContext(ctx, "SELECT 1 FROM audit_authorizations WHERE audit_id = ?", auditID).Scan(&existing)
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
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		auditID, authRec.Decision, authRec.OperatorID, authRec.Justification, confirmPtr,
		authRec.AuthorizedAt, authRec.AuthorizationSha256, hmacPtr, time.Now().UnixMilli(),
	); err != nil {
		return ErrAuditAuthConflict
	}

	authBytes, _ := json.Marshal(authRec)
	res, err := tx.ExecContext(
		ctx,
		"UPDATE audit_ledger SET human_authorization_json = ? WHERE id = ? AND human_authorization_json IS NULL",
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

func (s *Store) getAuditAuthorizationRow(ctx context.Context, auditID string) (*HumanAuthorizationRecord, error) {
	var ha HumanAuthorizationRecord
	var confirmRes, kmsHmac sql.NullString
	err := s.db.QueryRowContext(
		ctx,
		`SELECT decision, operator_id, justification, confirm_resource_id, authorized_at, authorization_sha256, kms_hmac_hex
		 FROM audit_authorizations WHERE audit_id = ?`,
		auditID,
	).Scan(&ha.Decision, &ha.OperatorID, &ha.Justification, &confirmRes, &ha.AuthorizedAt, &ha.AuthorizationSha256, &kmsHmac)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ha.ConfirmResourceID = confirmRes.String
	ha.KmsHmacHex = kmsHmac.String
	return &ha, nil
}

// VerifyAuditChainDetailed matches server/auditLedger.ts:verifyAuditChainDetailed across unbounded rows.
func (s *Store) VerifyAuditChainDetailed(ctx context.Context) (*AuditVerifyChainReport, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("sqlite store unavailable")
	}
	expectedPrev := AuditGenesisHash
	var prevSeq int64
	var afterSeq int64
	checked := 0

	fail := func(id, reason string) *AuditVerifyChainReport {
		return &AuditVerifyChainReport{
			Valid:         false,
			TotalChecked:  checked,
			FirstBrokenID: id,
			Reason:        reason,
			GenesisHash:   AuditGenesisHash,
			HeadHash:      expectedPrev,
			VerifiedAt:    time.Now().UTC().Format(time.RFC3339Nano),
		}
	}

	for {
		rows, err := s.db.QueryContext(
			ctx,
			`SELECT seq, id, target_resource, dag_root_hash, prev_audit_sha256, ground_truth_sha256,
			        verdict, ism_profile, actor_id, audit_flow_logs_json, human_authorization_json
			 FROM audit_ledger
			 WHERE seq > ?
			 ORDER BY seq ASC
			 LIMIT 500`,
			afterSeq,
		)
		if err != nil {
			return nil, err
		}

		type rowItem struct {
			seq         int64
			id          string
			targetRes   string
			dagRoot     string
			prevHash    string
			truthHash   string
			verdict     string
			ismProfile  string
			actorID     string
			flowLogsRaw string
			humanRaw    sql.NullString
		}

		batch := make([]rowItem, 0, 500)
		for rows.Next() {
			var it rowItem
			if err := rows.Scan(
				&it.seq, &it.id, &it.targetRes, &it.dagRoot, &it.prevHash, &it.truthHash,
				&it.verdict, &it.ismProfile, &it.actorID, &it.flowLogsRaw, &it.humanRaw,
			); err != nil {
				_ = rows.Close()
				return nil, err
			}
			batch = append(batch, it)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()

		if len(batch) == 0 {
			break
		}

		for _, it := range batch {
			checked++
			if it.seq <= prevSeq {
				return fail(it.id, fmt.Sprintf("non-ascending audit seq %d after %d", it.seq, prevSeq)), nil
			}
			if it.prevHash != expectedPrev {
				return fail(it.id, fmt.Sprintf("prevAuditSha256 mismatch at seq=%d (%s)", it.seq, it.id)), nil
			}

			var flowLogs []AuditFlowLogNode
			if err := json.Unmarshal([]byte(it.flowLogsRaw), &flowLogs); err != nil {
				return fail(it.id, fmt.Sprintf("malformed audit_flow_logs_json at seq=%d", it.seq)), nil
			}
			parts := make([]string, 0, len(flowLogs))
			for _, fl := range flowLogs {
				parts = append(parts, fl.EntrySha256)
			}
			recomputed := ComputeChainedAuditDigest(
				it.id,
				it.prevHash,
				it.targetRes,
				it.ismProfile,
				it.dagRoot,
				strings.Join(parts, ":"),
				it.actorID,
				it.verdict,
			)
			if recomputed != it.truthHash {
				return fail(it.id, fmt.Sprintf("groundTruthSha256 mismatch at seq=%d (%s)", it.seq, it.id)), nil
			}

			var ledgerAuth *HumanAuthorizationRecord
			if it.humanRaw.Valid && strings.TrimSpace(it.humanRaw.String) != "" {
				var ha HumanAuthorizationRecord
				if err := json.Unmarshal([]byte(it.humanRaw.String), &ha); err != nil {
					return fail(it.id, fmt.Sprintf("malformed human_authorization_json at seq=%d", it.seq)), nil
				}
				ledgerAuth = &ha
			}
			tableAuth, err := s.getAuditAuthorizationRow(ctx, it.id)
			if err != nil {
				return nil, err
			}

			effectiveAuth := ledgerAuth
			if effectiveAuth == nil {
				effectiveAuth = tableAuth
			}
			if effectiveAuth != nil {
				expectedAuthSha := ComputeAuthorizationDigest(
					it.truthHash,
					effectiveAuth.Decision,
					effectiveAuth.OperatorID,
					effectiveAuth.Justification,
					effectiveAuth.AuthorizedAt,
				)
				if expectedAuthSha != effectiveAuth.AuthorizationSha256 {
					return fail(it.id, fmt.Sprintf("authorizationSha256 tamper detected at seq=%d (%s)", it.seq, it.id)), nil
				}
				if ledgerAuth != nil && tableAuth != nil {
					if ledgerAuth.AuthorizationSha256 != tableAuth.AuthorizationSha256 ||
						ledgerAuth.Decision != tableAuth.Decision ||
						ledgerAuth.OperatorID != tableAuth.OperatorID {
						return fail(it.id, fmt.Sprintf("audit_authorizations mismatch with audit_ledger at seq=%d (%s)", it.seq, it.id)), nil
					}
				}
			}

			expectedPrev = it.truthHash
			prevSeq = it.seq
			afterSeq = it.seq
		}

		if len(batch) < 500 {
			break
		}
	}

	return &AuditVerifyChainReport{
		Valid:        true,
		TotalChecked: checked,
		GenesisHash:  AuditGenesisHash,
		HeadHash:     expectedPrev,
		VerifiedAt:   time.Now().UTC().Format(time.RFC3339Nano),
	}, nil
}

func (s *Store) VerifyAuditChain(ctx context.Context) (bool, int, error) {
	rep, err := s.VerifyAuditChainDetailed(ctx)
	if err != nil {
		return false, 0, err
	}
	return rep.Valid, rep.TotalChecked, nil
}

func (s *Store) QueryRecentAudits(ctx context.Context, limit int) ([]AuditSummaryRow, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("sqlite store unavailable")
	}
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT seq, id, timestamp, target_resource, dag_root_hash, prev_audit_sha256, ground_truth_sha256,
		        verdict, consensus_score, ism_profile, actor_id, opinions_json, applied_thresholds_json,
		        audit_flow_logs_json, ai_guardrails_json, human_authorization_json
		 FROM audit_ledger
		 ORDER BY seq DESC
		 LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AuditSummaryRow
	for rows.Next() {
		var r AuditSummaryRow
		var opJSON, threshJSON, flowJSON, guardJSON string
		var authJSON sql.NullString
		if err := rows.Scan(
			&r.Seq, &r.ID, &r.Timestamp, &r.TargetResource, &r.DagRootHash, &r.PrevAuditSha256, &r.GroundTruthSha256,
			&r.Verdict, &r.ConsensusScore, &r.IsmProfile, &r.ActorID, &opJSON, &threshJSON,
			&flowJSON, &guardJSON, &authJSON,
		); err != nil {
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
		out = append(out, r)
	}
	return out, rows.Err()
}
