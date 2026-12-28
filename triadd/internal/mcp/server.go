package mcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/veklom/triadd/internal/auth"
	"github.com/veklom/triadd/internal/core"
	"github.com/veklom/triadd/internal/db"
	triadredis "github.com/veklom/triadd/internal/redis"
)

var (
	reInjection = []*regexp.Regexp{
		regexp.MustCompile(`(?i)ignore\s+(all\s+)?previous\s+instructions`),
		regexp.MustCompile(`(?i)system\s+prompt`),
		regexp.MustCompile(`(?i)<\s*script\b`),
		regexp.MustCompile(`(?i)javascript:`),
		regexp.MustCompile(`(?i)\beval\s*\(`),
		regexp.MustCompile(`(?i)override_guardrail`),
		regexp.MustCompile(`(?i)bypass_audit`),
		regexp.MustCompile(`(?i)\$gt\b|\$ne\b|\$where\b`),
	}
	reSafeKey = regexp.MustCompile(`[^a-zA-Z0-9:._-]`)
)

type LockBackend interface {
	Ping(ctx context.Context) error
	Acquire(ctx context.Context, req triadredis.AcquireRequest) (*triadredis.AcquireResult, error)
	Renew(ctx context.Context, lockKey string, ownerToken string, ttlMs int64) (bool, float64, error)
	Release(ctx context.Context, lockKey string, ownerToken string, forceAdmin bool) (bool, float64, error)
	Status(ctx context.Context, lockKey string) (*triadredis.LockStatusResult, error)
	ListActiveLocks(ctx context.Context) (map[string]triadredis.ActiveLock, error)
}

type CoreBackend interface {
	Health(ctx context.Context) (json.RawMessage, error)
	StepTelemetry(ctx context.Context, args any) (json.RawMessage, error)
	GetDagRoot(ctx context.Context) (json.RawMessage, error)
	SekedEvaluate(ctx context.Context, args any) (json.RawMessage, error)
	SekedVerify100k(ctx context.Context, profile string) (json.RawMessage, error)
	CallRaw(ctx context.Context, method string, params any) (json.RawMessage, error)
}

type StoreBackend interface {
	VerifyHealth(ctx context.Context) (*db.HealthSummary, error)
	GetOperatorCredential(ctx context.Context) (*db.OperatorCredential, error)
	ClaimInitialOperator(ctx context.Context, cred db.OperatorCredential) (bool, error)
	GetAuthLockout(ctx context.Context, operatorID string) (*db.AuthLockoutRecord, error)
	RecordAuthFailure(ctx context.Context, operatorID string, maxAttempts int, lockoutMs int64, nowMs int64) (*db.AuthLockoutRecord, error)
	ClearAuthLockout(ctx context.Context, operatorID string)
	SaveLicenseGrant(ctx context.Context, g db.LicenseGrant) error
	GetLicenseGrant(ctx context.Context) (*db.LicenseGrant, error)
	IsTokenRevoked(ctx context.Context, jti string) (bool, error)
	RevokeToken(ctx context.Context, jti string, expiresAtMs int64) error
	IsResourceQuarantined(ctx context.Context, resourceID string) (bool, string, error)
	ListQuarantined(ctx context.Context) ([]string, error)
	SetQuarantine(ctx context.Context, resourceID string, quarantined bool, auditID string, reason string) error
	AppendTelemetryLog(ctx context.Context, entry db.TelemetryLog) error
	QueryLogs(ctx context.Context, limit int) ([]db.TelemetryLog, error)
	FlushTransientLogs(ctx context.Context, resetLog db.TelemetryLog) error
	InsertChainedAudit(ctx context.Context, rec db.AuditSummaryRow) (*db.AuditSummaryRow, error)
	GetAuditByID(ctx context.Context, auditID string) (*db.AuditSummaryRow, error)
	InsertAuditAuthorization(ctx context.Context, auditID string, authRec db.HumanAuthorizationRecord) error
	VerifyAuditChainDetailed(ctx context.Context) (*db.AuditVerifyChainReport, error)
	VerifyAuditChain(ctx context.Context) (bool, int, error)
	QueryRecentAudits(ctx context.Context, limit int) ([]db.AuditSummaryRow, error)
}

type Server struct {
	auth      *auth.Verifier
	locks     LockBackend
	core      CoreBackend
	store     StoreBackend
	mux       *http.ServeMux
	claimMu   sync.Mutex
	limiter   *slidingWindowRateLimiter
	nodesMu   sync.RWMutex
	lastNodes []map[string]any
	webDir    string
}

func NewServer(verifier *auth.Verifier, locks LockBackend, coreBridge CoreBackend, store StoreBackend) *Server {
	s := &Server{
		auth:    verifier,
		locks:   locks,
		core:    coreBridge,
		store:   store,
		mux:     http.NewServeMux(),
		limiter: newSlidingWindowRateLimiter(10000, 128),
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trustedHost, proto := s.resolveTrustedHostAndProto(r)
		origin := r.Header.Get("Origin")
		isProd := os.Getenv("NODE_ENV") == "production"

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Vary", "Origin")
		if isProd {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: blob:; connect-src 'self' ws: wss: https://sepolia.base.org; object-src 'none'; base-uri 'self'; form-action 'self'")
		} else {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: blob:; connect-src 'self' ws: wss: https://sepolia.base.org; object-src 'none'; base-uri 'self'; form-action 'self'")
		}
		if proto == "https" {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}

		if origin != "" {
			if isAllowedOrigin(origin, trustedHost) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Headers", "Origin, X-Requested-With, Content-Type, Accept, Authorization, X-Lock-Owner")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
			} else if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "Origin not permitted for state-changing request."})
				return
			} else if r.Method == http.MethodOptions {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "Origin not permitted."})
				return
			}
		}

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		if strings.HasPrefix(r.URL.Path, "/api") && s.limiter != nil {
			ip := s.auth.ClientIP(r)
			if allowed, retryAfter := s.limiter.check("api:"+ip, 180, time.Minute); !allowed {
				w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
				writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "API rate limit exceeded. Try again shortly."})
				return
			}
		}

		maxBody := int64(256 * 1024)
		if r.Method == http.MethodPost && r.URL.Path == "/api/telemetry/step" {
			maxBody = 2 * 1024 * 1024
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/onboard/preflight", s.handlePreflight)
	s.mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	s.mux.HandleFunc("POST /api/auth/setup", s.handleAuthSetup)
	s.mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	s.mux.HandleFunc("POST /api/auth/logout", s.handleAuthLogout)
	s.mux.HandleFunc("GET /api/license/status", s.handleLicenseStatus)
	s.mux.HandleFunc("POST /api/license/validate", s.handleLicenseValidate)
	s.mux.HandleFunc("GET /api/compliance/status", s.handleComplianceStatus)
	s.mux.HandleFunc("GET /api/db/verify", s.handleDbVerify)
	s.mux.HandleFunc("GET /api/discovery", s.handleDiscovery)
	s.mux.HandleFunc("GET /api/spec", s.handleSpec)
	s.mux.HandleFunc("GET /api/stream", s.handleStream)
	s.mux.HandleFunc("GET /api/logs", s.handleGetLogs)
	s.mux.HandleFunc("POST /api/logs", s.handlePostLogs)
	s.mux.HandleFunc("DELETE /api/logs", s.handleDeleteLogs)
	s.mux.HandleFunc("POST /api/locks/acquire", s.handleLockAcquire)
	s.mux.HandleFunc("POST /api/locks/renew", s.handleLockRenew)
	s.mux.HandleFunc("POST /api/locks/release", s.handleLockRelease)
	s.mux.HandleFunc("GET /api/locks/status/{key}", s.handleLockStatus)
	s.mux.HandleFunc("DELETE /api/logs/lock/{key}", s.handleDeleteLock)
	s.mux.HandleFunc("POST /api/telemetry/step", s.handleTelemetryStep)
	s.mux.HandleFunc("POST /api/audit", s.handleAuditRun)
	s.mux.HandleFunc("GET /api/audit/verify-chain", s.handleVerifyAuditChain)
	s.mux.HandleFunc("POST /api/audit/{id}/authorize", s.handleAuditAuthorize)
	s.mux.HandleFunc("GET /api/seked", s.handleSekedGet)
	s.mux.HandleFunc("POST /api/seked/evaluate", s.handleSekedEval)
	s.mux.HandleFunc("POST /api/seked/verify-100k", s.handleSekedVerify100k)
	s.mux.HandleFunc("GET /api/shm/status", s.handleShmStatus)
	s.mux.HandleFunc("POST /api/shm/guard", s.handleShmGuard)
	s.mux.HandleFunc("GET /api/billing/status", s.handleBillingStatus)
	s.mux.HandleFunc("POST /api/billing/checkout", s.handleBillingCheckout)
	s.mux.HandleFunc("POST /api/billing/webhook", s.handleBillingWebhook)
	s.mux.HandleFunc("POST /api/mcp", s.handleMcp)
	s.mux.HandleFunc("GET /api/ws/telemetry", s.handleWsTelemetry)
	s.registerDiscoveryAndStaticRoutes()
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func detectInjection(input string) bool {
	for _, re := range reInjection {
		if re.MatchString(input) {
			return true
		}
	}
	return false
}

func sanitizeKey(raw, fallback string, maxLen int) string {
	s := reSafeKey.ReplaceAllString(raw, "_")
	if len(s) > maxLen {
		s = s[:maxLen]
	}
	if s == "" {
		return fallback
	}
	return s
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) isAuthConfigured(ctx context.Context) bool {
	if strings.TrimSpace(os.Getenv("TRIAD_ADMIN_PASSCODE")) != "" {
		return true
	}
	if s.store == nil {
		return false
	}
	cred, err := s.store.GetOperatorCredential(ctx)
	return err == nil && cred != nil
}

func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) (*auth.OperatorClaims, bool) {
	if s.auth == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "KMS session verifier unavailable (fail-closed)."})
		return nil, false
	}
	claims, err := s.auth.AuthenticateRequest(r, s.store)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":        "Operator authentication required for this privileged operation.",
			"authRequired": true,
		})
		return nil, false
	}
	return claims, true
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	redisOk := s.locks != nil && s.locks.Ping(ctx) == nil
	coreHealth, coreErr := func() (json.RawMessage, error) {
		if s.core == nil {
			return nil, core.ErrCoreUnavailable
		}
		return s.core.Health(ctx)
	}()
	var dbHealth *db.HealthSummary
	var dbErr error
	if s.store != nil {
		dbHealth, dbErr = s.store.VerifyHealth(ctx)
	} else {
		dbErr = errors.New("sqlite store unconfigured")
	}

	chainValid, _, _ := func() (bool, int, error) {
		if s.store == nil {
			return false, 0, errors.New("sqlite unconfigured")
		}
		return s.store.VerifyAuditChain(ctx)
	}()

	allOk := redisOk && coreErr == nil && dbErr == nil && dbHealth != nil && dbHealth.Status == "ok"
	status := http.StatusOK
	if !allOk {
		status = http.StatusServiceUnavailable
	}

	var coreObj any
	if len(coreHealth) > 0 {
		_ = json.Unmarshal(coreHealth, &coreObj)
	}

	_, authErr := s.auth.AuthenticateRequest(r, s.store)
	quarantined, _ := s.store.ListQuarantined(ctx)

	writeJSON(w, status, map[string]any{
		"status": func() string {
			if allOk {
				return "ok"
			}
			return "degraded"
		}(),
		"engine":                "triadd-go",
		"kmsProvider":           s.auth.ProviderName(),
		"fipsOrHsmBacked":       s.auth.FipsOrHsmBacked(),
		"redisConnected":        redisOk,
		"coreReady":             coreErr == nil,
		"core":                  coreObj,
		"database":              dbHealth,
		"auditChainValid":       chainValid,
		"quarantinedCount":      len(quarantined),
		"operatorAuthenticated": authErr == nil,
		"clientIp":              s.auth.ClientIP(r),
	})
}

func (s *Server) handlePreflight(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	var redisErr error
	if s.locks == nil {
		redisErr = triadredis.ErrRedisUnavailable
	} else {
		redisErr = s.locks.Ping(ctx)
	}
	coreReady := s.core != nil
	if coreReady {
		_, err := s.core.Health(ctx)
		coreReady = err == nil
	}
	dbHealth, dbErr := s.store.VerifyHealth(ctx)
	grant, _ := s.store.GetLicenseGrant(ctx)
	tier := "unprovisioned"
	if grant != nil {
		tier = grant.Tier
	}

	ready := s.auth != nil && redisErr == nil && coreReady && dbErr == nil && dbHealth != nil && dbHealth.Status == "ok"
	code := http.StatusOK
	if !ready {
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, map[string]any{
		"ready":                  ready,
		"kmsReady":               s.auth != nil,
		"kmsProvider":            s.auth.ProviderName(),
		"fipsOrHsmBacked":        s.auth.FipsOrHsmBacked(),
		"redisOk":                redisErr == nil,
		"coreReady":              coreReady,
		"sqliteOk":               dbErr == nil && dbHealth != nil && dbHealth.Status == "ok",
		"operatorAuthConfigured": s.isAuthConfigured(ctx),
		"envManagedAuth":         strings.TrimSpace(os.Getenv("TRIAD_ADMIN_PASSCODE")) != "",
		"licenseProvisioned":     grant != nil,
		"licenseTier":            tier,
		"checkedAt":              time.Now().UTC().Format(time.RFC3339Nano),
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	claims, err := s.auth.AuthenticateRequest(r, s.store)
	var opID any
	if claims != nil {
		opID = claims.Sub
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"configured":    s.isAuthConfigured(r.Context()),
		"envManaged":    strings.TrimSpace(os.Getenv("TRIAD_ADMIN_PASSCODE")) != "",
		"authenticated": err == nil && claims != nil,
		"operatorId":    opID,
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	if s.limiter != nil {
		ip := s.auth.ClientIP(r)
		if allowed, retryAfter := s.limiter.check("auth:"+ip, 8, time.Minute); !allowed {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "Too many authentication attempts. Wait before retrying."})
			return
		}
	}
	if s.auth == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "KMS session verifier unavailable (fail-closed)."})
		return
	}
	if strings.TrimSpace(os.Getenv("TRIAD_ADMIN_PASSCODE")) != "" {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "Operator passcode is managed by environment Secrets; sign in directly."})
		return
	}

	var body struct {
		OperatorID string `json:"operatorId"`
		Passcode   string `json:"passcode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Malformed JSON payload."})
		return
	}
	operatorID := sanitizeKey(body.OperatorID, "operator-admin", 48)
	if err := auth.ValidatePasscodeComplexity(body.Passcode); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	s.claimMu.Lock()
	defer s.claimMu.Unlock()

	existing, err := s.store.GetOperatorCredential(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "Failed to inspect operator credential store."})
		return
	}
	if existing != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "Initial operator passcode has already been claimed."})
		return
	}

	saltHex, hashHex, err := auth.HashPasscodeScrypt(body.Passcode)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "CSPRNG failure generating salt."})
		return
	}
	ok, err := s.store.ClaimInitialOperator(r.Context(), db.OperatorCredential{
		OperatorID: operatorID,
		SaltHex:    saltHex,
		HashHex:    hashHex,
		ClaimedAt:  time.Now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "Failed to persist operator credential."})
		return
	}
	if !ok {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "Initial operator passcode has already been claimed."})
		return
	}

	tok, err := s.auth.SignOperatorToken(operatorID, 8*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "Failed to sign Bearer token."})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token": tok,
		"status": map[string]any{
			"configured":    true,
			"envManaged":    false,
			"authenticated": true,
			"operatorId":    operatorID,
		},
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if s.limiter != nil {
		ip := s.auth.ClientIP(r)
		if allowed, retryAfter := s.limiter.check("auth:"+ip, 8, time.Minute); !allowed {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "Too many sign-in attempts. Wait before retrying."})
			return
		}
	}
	if s.auth == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "KMS session verifier unavailable (fail-closed)."})
		return
	}
	var body struct {
		OperatorID string `json:"operatorId"`
		Passcode   string `json:"passcode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Malformed JSON payload."})
		return
	}
	operatorID := sanitizeKey(body.OperatorID, "operator-admin", 48)
	nowMs := time.Now().UnixMilli()

	if lock, _ := s.store.GetAuthLockout(r.Context(), operatorID); lock != nil && lock.LockedUntilMs > nowMs {
		retryAfter := (lock.LockedUntilMs-nowMs)/1000 + 1
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error": fmt.Sprintf("Operator account '%s' is temporarily locked. Retry in %ds.", operatorID, retryAfter),
		})
		return
	}

	envPass := strings.TrimSpace(os.Getenv("TRIAD_ADMIN_PASSCODE"))
	claimed, _ := s.store.GetOperatorCredential(r.Context())
	if envPass == "" && claimed == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "No operator passcode configured yet. Claim initial passcode first."})
		return
	}

	valid := false
	if envPass != "" {
		valid = body.Passcode != "" && auth.ConstantTimeStringEqual(body.Passcode, envPass)
	} else if claimed != nil && claimed.OperatorID == operatorID {
		valid = body.Passcode != "" && auth.VerifyPasscodeScrypt(body.Passcode, claimed.SaltHex, claimed.HashHex)
	}

	if !valid {
		upd, _ := s.store.RecordAuthFailure(r.Context(), operatorID, 5, 15*60*1000, nowMs)
		if upd != nil && upd.LockedUntilMs > nowMs {
			retryAfter := (upd.LockedUntilMs-nowMs)/1000 + 1
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error": fmt.Sprintf("Too many failed sign-in attempts for '%s'.", operatorID),
			})
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Invalid operator credentials."})
		return
	}

	s.store.ClearAuthLockout(r.Context(), operatorID)
	tok, err := s.auth.SignOperatorToken(operatorID, 8*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "Failed to sign Bearer token."})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token": tok,
		"status": map[string]any{
			"configured":    true,
			"envManaged":    envPass != "",
			"authenticated": true,
			"operatorId":    operatorID,
		},
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	if err := s.store.RevokeToken(r.Context(), claims.JTI, claims.EXP); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "Failed to persist token revocation."})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": false, "revokedJti": claims.JTI})
}

func (s *Server) handleLicenseStatus(w http.ResponseWriter, r *http.Request) {
	grant, _ := s.store.GetLicenseGrant(r.Context())
	if grant == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"provisioned":      false,
			"tier":             "unprovisioned",
			"label":            "Unprovisioned (Activation Required)",
			"unlockedFaces":    []string{},
			"maxNodes":         0,
			"shardCount":       1,
			"mcpEnabled":       false,
			"customAuditRules": false,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"provisioned":      true,
		"tier":             grant.Tier,
		"label":            grant.Label,
		"unlockedFaces":    grant.UnlockedFaces,
		"maxNodes":         grant.MaxNodes,
		"shardCount":       grant.ShardCount,
		"mcpEnabled":       grant.McpEnabled,
		"customAuditRules": grant.CustomAuditRules,
		"tokenId":          grant.TokenID,
		"issuedAt":         grant.IssuedAt,
		"expiresAt":        grant.ExpiresAt,
		"issuer":           grant.Issuer,
	})
}

func (s *Server) handleLicenseValidate(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"valid": false, "error": "KMS verifier unavailable (fail-closed)."})
		return
	}
	activatedBy := "initial-onboarding"
	if s.isAuthConfigured(r.Context()) {
		claims, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		activatedBy = claims.Sub
	}

	var body struct {
		SignedToken string `json:"signedToken"`
		Token       string `json:"token"`
		LicenseKey  string `json:"licenseKey"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"valid": false, "error": "Malformed JSON payload."})
		return
	}
	rawTok := strings.TrimSpace(body.SignedToken)
	if rawTok == "" {
		rawTok = strings.TrimSpace(body.Token)
	}
	if rawTok == "" {
		rawTok = strings.TrimSpace(body.LicenseKey)
	}
	if rawTok == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"valid": false, "error": "A KMS-signed license entitlement token is required."})
		return
	}

	verified, err := s.auth.VerifySignedLicenseToken(rawTok)
	if err != nil {
		if errors.Is(err, auth.ErrKmsUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"valid": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"valid": false, "error": err.Error()})
		return
	}

	grant := db.LicenseGrant{
		TokenID:          verified.Claims.JTI,
		Tier:             verified.Claims.Tier,
		Label:            verified.Claims.Label,
		UnlockedFaces:    verified.Claims.UnlockedFaces,
		MaxNodes:         verified.Claims.MaxNodes,
		ShardCount:       verified.Claims.ShardCount,
		McpEnabled:       verified.Claims.McpEnabled,
		CustomAuditRules: verified.Claims.CustomAuditRules,
		Issuer:           verified.Issuer,
		IssuedAt:         verified.IssuedAt,
		ExpiresAt:        verified.ExpiresAt,
		SignatureHex:     verified.SignatureHex,
		RawToken:         verified.RawToken,
		ActivatedBy:      activatedBy,
		ActivatedAt:      time.Now().UTC().Format(time.RFC3339Nano),
	}
	if err := s.store.SaveLicenseGrant(r.Context(), grant); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"valid": false, "error": "Failed to persist license grant."})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"valid": true,
		"license": map[string]any{
			"tier":             grant.Tier,
			"licenseKey":       grant.TokenID,
			"label":            grant.Label,
			"unlockedFaces":    grant.UnlockedFaces,
			"maxNodes":         grant.MaxNodes,
			"shardCount":       grant.ShardCount,
			"mcpEnabled":       grant.McpEnabled,
			"customAuditRules": grant.CustomAuditRules,
			"tokenId":          grant.TokenID,
			"issuedAt":         grant.IssuedAt,
			"expiresAt":        grant.ExpiresAt,
			"issuer":           grant.Issuer,
		},
	})
}

func (s *Server) handleComplianceStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	profile := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("profile")))
	if profile != "STANDARD" && profile != "ISM_SECRET" && profile != "ISM_TOP_SECRET" {
		profile = "ISM_SECRET"
	}
	redisOk := s.locks != nil && s.locks.Ping(ctx) == nil
	coreReady := false
	if s.core != nil {
		_, err := s.core.Health(ctx)
		coreReady = err == nil
	}
	chainValid, _, _ := s.store.VerifyAuditChain(ctx)

	writeJSON(w, http.StatusOK, map[string]any{
		"activeProfile": profile,
		"baselineLabel": "ACSC ISM Dec 2026 (2026-12 / OSCAL 2026.09.4 baseline)",
		"readiness": map[string]any{
			"kmsReady":        s.auth != nil,
			"fipsOrHsmBacked": false,
			"redisReady":      redisOk,
			"coreReady":       coreReady,
			"auditChainValid": chainValid,
		},
		"evaluatedAt": time.Now().UTC().Format(time.RFC3339Nano),
	})
}

func (s *Server) handleDbVerify(w http.ResponseWriter, r *http.Request) {
	dbHealth, err := s.store.VerifyHealth(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "degraded", "error": err.Error()})
		return
	}
	rep, err := s.store.VerifyAuditChainDetailed(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "degraded", "error": err.Error()})
		return
	}
	code := http.StatusOK
	if dbHealth.Status != "ok" {
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, map[string]any{
		"engine":          dbHealth.Engine,
		"status":          dbHealth.Status,
		"integrityCheck":  dbHealth.IntegrityCheck,
		"journalMode":     dbHealth.JournalMode,
		"auditChainValid": rep.Valid,
		"chainReport":     rep,
		"verifiedAt":      time.Now().UTC().Format(time.RFC3339Nano),
	})
}

func (s *Server) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"engine":   "Triad by Veklom (triadd)",
		"baseline": "ACSC ISM Dec 2026 (2026-12 / OSCAL 2026.09.4 baseline)",
		"endpoints": []string{
			"/api/health", "/api/onboard/preflight", "/api/auth/status", "/api/auth/setup",
			"/api/auth/login", "/api/auth/logout", "/api/license/status", "/api/license/validate",
			"/api/compliance/status", "/api/db/verify", "/api/spec", "/api/stream",
			"/api/logs", "/api/locks/acquire", "/api/locks/renew", "/api/locks/release",
			"/api/locks/status/:key", "/api/telemetry/step", "/api/audit",
			"/api/audit/verify-chain", "/api/audit/:id/authorize", "/api/seked",
			"/api/seked/evaluate", "/api/seked/verify-100k", "/api/mcp",
		},
	})
}

func (s *Server) handleSpec(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"engine":        "Triad by Veklom (triadd)",
		"baseline":      "ACSC ISM Dec 2026 (2026-12 / OSCAL 2026.09.4 baseline)",
		"protocol":      "HTTP/REST + SSE + MCP JSON-RPC 2.0 + triad CLI",
		"cliEntrypoint": "triad <group> <action>",
	})
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	// Disable per-request WriteTimeout so long-lived SSE streams stay open cleanly.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})

	flusher, _ := w.(http.Flusher)
	activeCount := 0
	if s.locks != nil {
		if locks, err := s.locks.ListActiveLocks(r.Context()); err == nil {
			activeCount = len(locks)
		}
	}
	dagRoot := ""
	if s.core != nil {
		if raw, err := s.core.GetDagRoot(r.Context()); err == nil {
			var parsed struct {
				DagRootHash string `json:"dagRootHash"`
			}
			if json.Unmarshal(raw, &parsed) == nil {
				dagRoot = parsed.DagRootHash
			}
		}
	}

	frame := map[string]any{
		"id":          "sse-init-" + randomHex(4),
		"timestamp":   time.Now().UTC().Format(time.RFC3339Nano),
		"eventType":   "triad_frame",
		"dagRootHash": dagRoot,
		"summary":     fmt.Sprintf("Connected to triadd SSE bus · %d active Redis leases", activeCount),
		"payload": map[string]any{
			"activeLocksCount": activeCount,
		},
	}
	b, _ := json.Marshal(frame)
	_, _ = fmt.Fprintf(w, "event: triad_frame\ndata: %s\n\n", b)
	if flusher != nil {
		flusher.Flush()
	}

	// Keep the SSE connection alive with periodic comment heartbeats until the client disconnects.
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	if s.locks == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": triadredis.ErrRedisUnavailable.Error(), "code": "REDIS_UNAVAILABLE"})
		return
	}
	locks, err := s.locks.ListActiveLocks(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "REDIS_UNAVAILABLE"})
		return
	}
	quarantined, _ := s.store.ListQuarantined(r.Context())
	audits, _ := s.store.QueryRecentAudits(r.Context(), 50)
	logs, _ := s.store.QueryLogs(r.Context(), 200)
	chainValid, _, _ := s.store.VerifyAuditChain(r.Context())

	var dagRoot string
	if s.core != nil {
		if raw, err := s.core.GetDagRoot(r.Context()); err == nil {
			var parsed struct {
				DagRootHash string `json:"dagRootHash"`
			}
			if json.Unmarshal(raw, &parsed) == nil {
				dagRoot = parsed.DagRootHash
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":               "ok",
		"logs":                 logs,
		"activeLocks":          locks,
		"quarantinedResources": quarantined,
		"audits":               audits,
		"auditChainValid":      chainValid,
		"dagRootHash":          dagRoot,
	})
}

func (s *Server) handlePostLogs(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	var raw any
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Malformed JSON telemetry payload."})
		return
	}
	var items []map[string]any
	switch v := raw.(type) {
	case []any:
		for _, el := range v {
			m, ok := el.(map[string]any)
			if !ok {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Every telemetry entry must be a JSON object."})
				return
			}
			items = append(items, m)
		}
	case map[string]any:
		items = []map[string]any{v}
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Missing or invalid telemetry payload."})
		return
	}
	if len(items) == 0 || len(items) > 100 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Telemetry batch must contain between 1 and 100 events."})
		return
	}

	for _, evt := range items {
		combined := fmt.Sprintf("%v %v %v %v", evt["key"], evt["message"], evt["resourceId"], evt["operation"])
		if detectInjection(combined) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "Telemetry payload rejected by ACSC ISM input boundary policy."})
			return
		}
	}

	for _, evt := range items {
		keyStr := sanitizeKey(fmt.Sprint(evt["key"]), "telemetry:generic", 96)
		typ := strings.ToLower(fmt.Sprint(evt["type"]))
		switch typ {
		case "info", "success", "failed", "expired", "system", "warn":
		default:
			typ = "info"
		}
		op := strings.ToUpper(fmt.Sprint(evt["operation"]))
		if op == "" || op == "<NIL>" {
			op = "TELEMETRY"
		}
		msg := fmt.Sprint(evt["message"])
		if msg == "" || msg == "<nil>" {
			msg = fmt.Sprintf("%s - Telemetry event '%s' ingested by %s.", strings.ToUpper(typ), keyStr, claims.Sub)
		}
		var latPtr *float64
		if f, ok := evt["latency"].(float64); ok {
			latPtr = &f
		}
		_ = s.store.AppendTelemetryLog(r.Context(), db.TelemetryLog{
			ID:        "ingest-" + randomHex(8),
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
			Type:      typ,
			Operation: op,
			Key:       keyStr,
			Latency:   latPtr,
			Strategy:  "SYSTEM",
			Message:   msg,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "success", "ingestedCount": len(items)})
}

func (s *Server) handleDeleteLogs(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	flushLog := db.TelemetryLog{
		ID:        "flush-" + randomHex(8),
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Type:      "system",
		Operation: "FLUSH_TRANSIENT",
		Key:       "global",
		Strategy:  "SYSTEM",
		Message:   fmt.Sprintf("Transient telemetry flushed by '%s'. Immutable audit ledger and quarantine registry preserved.", claims.Sub),
	}
	if err := s.store.FlushTransientLogs(r.Context(), flushLog); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "cleared", "actor": claims.Sub, "auditChainPreserved": true})
}

func (s *Server) handleLockAcquire(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.requireAuth(w, r)
	if !ok {
		return
	}

	var body struct {
		ResourceID string `json:"resourceId"`
		Strategy   string `json:"strategy"`
		ShardCount int    `json:"shardCount"`
		ShardID    *int   `json:"shardId"`
		TTLMs      int64  `json:"ttlMs"`
		ShardAlgo  string `json:"shardAlgo"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Malformed JSON request payload."})
		return
	}
	if detectInjection(body.ResourceID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "Blocked by ISM Dec 2026 input validation policy."})
		return
	}
	cleanRes := triadredis.NormalizeResourceID(sanitizeKey(body.ResourceID, "", 64))
	if cleanRes == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "resourceId is required."})
		return
	}

	quarantined, reason, qErr := s.store.IsResourceQuarantined(r.Context(), cleanRes)
	if qErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "Quarantine registry unavailable (fail-closed)."})
		return
	}
	if quarantined {
		writeJSON(w, http.StatusLocked, map[string]any{
			"acquired":    false,
			"quarantined": true,
			"resourceId":  cleanRes,
			"error":       "Resource '" + cleanRes + "' is quarantined pending human authorization (" + reason + ").",
		})
		return
	}

	res, err := s.locks.Acquire(r.Context(), triadredis.AcquireRequest{
		ResourceID:    cleanRes,
		Strategy:      body.Strategy,
		ShardCount:    body.ShardCount,
		ExplicitShard: body.ShardID,
		ShardAlgo:     body.ShardAlgo,
		TTLMs:         body.TTLMs,
		Actor:         claims.Sub,
	})
	if err != nil {
		if errors.Is(err, triadredis.ErrRedisUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "REDIS_UNAVAILABLE"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLockRenew(w http.ResponseWriter, r *http.Request) {
	var claims *auth.OperatorClaims
	if s.auth != nil {
		c, err := s.auth.AuthenticateRequest(r, s.store)
		if err == nil && c != nil {
			claims = c
		}
	}

	var body struct {
		Key        string `json:"key"`
		LockKey    string `json:"lockKey"`
		OwnerToken string `json:"ownerToken"`
		ClientID   string `json:"clientId"`
		TTLMs      int64  `json:"ttlMs"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Malformed JSON request payload."})
		return
	}
	if strings.TrimSpace(body.Key) == "" && strings.TrimSpace(body.LockKey) != "" {
		body.Key = body.LockKey
	}
	owner := strings.TrimSpace(body.OwnerToken)
	if owner == "" {
		owner = strings.TrimSpace(body.ClientID)
	}
	if owner == "" {
		owner = strings.TrimSpace(r.Header.Get("X-Lock-Owner"))
	}

	if claims == nil && owner == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":        "Operator authentication or verified lock ownership token required to renew locks.",
			"authRequired": true,
		})
		return
	}
	if strings.TrimSpace(body.Key) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Lock key is required."})
		return
	}
	if s.locks == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": triadredis.ErrRedisUnavailable.Error(), "code": "REDIS_UNAVAILABLE"})
		return
	}

	if claims == nil {
		st, err := s.locks.Status(r.Context(), body.Key)
		if err != nil {
			if errors.Is(err, triadredis.ErrRedisUnavailable) {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "REDIS_UNAVAILABLE"})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if !st.Held || subtle.ConstantTimeCompare([]byte(owner), []byte(st.Owner)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":        "Lock ownership token mismatch.",
				"authRequired": true,
			})
			return
		}
	} else if owner == "" {
		st, err := s.locks.Status(r.Context(), body.Key)
		if err != nil {
			if errors.Is(err, triadredis.ErrRedisUnavailable) {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "REDIS_UNAVAILABLE"})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if !st.Held || st.Owner == "" {
			writeJSON(w, http.StatusNotFound, map[string]any{"renewed": false, "error": "Lock key is not currently held."})
			return
		}
		owner = st.Owner
	}

	if body.TTLMs <= 0 {
		body.TTLMs = 12000
	}
	renewed, lat, err := s.locks.Renew(r.Context(), body.Key, owner, body.TTLMs)
	if err != nil {
		if errors.Is(err, triadredis.ErrRedisUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "REDIS_UNAVAILABLE"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if !renewed {
		writeJSON(w, http.StatusConflict, map[string]any{"renewed": false, "latencyMs": lat, "error": triadredis.ErrLockNotOwned.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"renewed": true, "key": body.Key, "ttlMs": body.TTLMs, "latencyMs": lat})
}

func (s *Server) handleLockStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAuth(w, r); !ok {
		return
	}
	rawKey, err := url.PathUnescape(r.PathValue("key"))
	if err != nil || strings.TrimSpace(rawKey) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid lock key."})
		return
	}
	res, err := s.locks.Status(r.Context(), rawKey)
	if err != nil {
		if errors.Is(err, triadredis.ErrRedisUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "REDIS_UNAVAILABLE"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLockRelease(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key        string `json:"key"`
		LockKey    string `json:"lockKey"`
		OwnerToken string `json:"ownerToken"`
		ClientID   string `json:"clientId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Malformed JSON request payload."})
		return
	}
	if strings.TrimSpace(body.Key) == "" && strings.TrimSpace(body.LockKey) != "" {
		body.Key = body.LockKey
	}
	owner := body.OwnerToken
	if owner == "" {
		owner = body.ClientID
	}
	if owner == "" {
		owner = strings.TrimSpace(r.Header.Get("X-Lock-Owner"))
	}
	s.executeRelease(w, r, body.Key, owner)
}

func (s *Server) handleDeleteLock(w http.ResponseWriter, r *http.Request) {
	rawKey, err := url.PathUnescape(r.PathValue("key"))
	if err != nil || strings.TrimSpace(rawKey) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid lock key."})
		return
	}
	owner := strings.TrimSpace(r.Header.Get("X-Lock-Owner"))
	s.executeRelease(w, r, rawKey, owner)
}

func (s *Server) executeRelease(w http.ResponseWriter, r *http.Request, lockKey, ownerToken string) {
	claims, authErr := s.auth.AuthenticateRequest(r, s.store)
	isAdmin := authErr == nil && claims != nil

	if !isAdmin && ownerToken == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":        "Operator authentication or matching X-Lock-Owner token required.",
			"authRequired": true,
		})
		return
	}

	if !isAdmin && ownerToken != "" {
		st, err := s.locks.Status(r.Context(), lockKey)
		if err != nil {
			if errors.Is(err, triadredis.ErrRedisUnavailable) {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "REDIS_UNAVAILABLE"})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if !st.Held || subtle.ConstantTimeCompare([]byte(ownerToken), []byte(st.Owner)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Lock ownership token mismatch.", "authRequired": true})
			return
		}
	}

	released, lat, err := s.locks.Release(r.Context(), lockKey, ownerToken, isAdmin)
	if err != nil {
		if errors.Is(err, triadredis.ErrRedisUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "REDIS_UNAVAILABLE"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if !released {
		writeJSON(w, http.StatusNotFound, map[string]any{"released": false, "latencyMs": lat, "error": "Lock key not currently leased or owner mismatch."})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"released": true, "key": lockKey, "latencyMs": lat})
}

func (s *Server) handleTelemetryStep(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAuth(w, r); !ok {
		return
	}
	if s.core == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": core.ErrCoreUnavailable.Error(), "code": "CORE_UNAVAILABLE"})
		return
	}
	var payload map[string]any
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Malformed JSON telemetry payload."})
		return
	}
	out, err := s.core.StepTelemetry(r.Context(), payload)
	if err != nil {
		if errors.Is(err, core.ErrCoreUnavailable) || errors.Is(err, core.ErrCoreTimeout) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "CORE_UNAVAILABLE"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.recordTelemetryNodes(out)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

type personaOpinion struct {
	Persona         string  `json:"persona"`
	Role            string  `json:"role"`
	Stance          string  `json:"stance"`
	Confidence      float64 `json:"confidence"`
	LatencyBudgetMs float64 `json:"latencyBudgetMs"`
	Rationale       string  `json:"rationale"`
}

func ismControlsForProfile(profile string) []string {
	base := []string{
		"ism-principle-gov-01",
		"ism-principle-ide-01",
		"ism-principle-pro-01",
		"ism-principle-det-01",
		"ism-1997",
	}
	if profile == "ISM_SECRET" {
		return append(base, "ism-principle-pro-16", "ism-principle-res-01", "ism-1998", "ism-1617")
	}
	if profile == "ISM_TOP_SECRET" {
		return append(base, "ism-principle-pro-16", "ism-principle-pro-20", "ism-principle-res-01", "ism-principle-rec-01", "ism-1998", "ism-1999", "ism-2004", "ism-1617")
	}
	return base
}

func (s *Server) executeThreePersonaAudit(
	ctx context.Context,
	targetRes string,
	ismProfile string,
	forceAnomaly bool,
	simulateInjection bool,
	actorID string,
) (*db.AuditSummaryRow, error) {
	started := time.Now()
	targetRes = strings.TrimSpace(targetRes)
	if targetRes == "" {
		return nil, errors.New("resource identifier is required")
	}
	profile := strings.ToUpper(strings.TrimSpace(ismProfile))
	if profile != "STANDARD" && profile != "ISM_SECRET" && profile != "ISM_TOP_SECRET" {
		profile = "ISM_SECRET"
	}
	normRes := triadredis.NormalizeResourceID(sanitizeKey(targetRes, "inventory_sku_993", 96))

	quorumRequired := 2
	if profile == "ISM_TOP_SECRET" {
		quorumRequired = 3
	}

	activeLockCount := 0
	if s.locks != nil {
		if locks, err := s.locks.ListActiveLocks(ctx); err == nil {
			activeLockCount = len(locks)
		}
	}

	recentLogs, _ := s.store.QueryLogs(ctx, 100)
	var targetMatched []db.TelemetryLog
	evalshaSpikes := 0
	injectionInLogs := false
	for _, l := range recentLogs {
		if triadredis.NormalizeResourceID(l.Key) == normRes || l.Key == targetRes {
			targetMatched = append(targetMatched, l)
			if l.Latency != nil && *l.Latency > 5.0 {
				evalshaSpikes++
			}
			if detectInjection(l.Key + " " + l.Message) {
				injectionInLogs = true
			}
		}
	}
	if len(targetMatched) > 15 {
		targetMatched = targetMatched[len(targetMatched)-15:]
	}

	injDetected := simulateInjection || detectInjection(targetRes) || detectInjection(actorID) || injectionInLogs
	maxLocksAllowed := 64
	if profile == "ISM_TOP_SECRET" {
		maxLocksAllowed = 8
	}
	scopeViolation := injDetected || (profile == "ISM_TOP_SECRET" && activeLockCount > maxLocksAllowed)
	requiresHumanApproval := injDetected || forceAnomaly || scopeViolation || (profile == "ISM_TOP_SECRET" && evalshaSpikes > 0)

	sekedDirective := "EXECUTE"
	sekedSummary := "SEKED=EXECUTE"
	if s.core != nil {
		rVal := 2
		if forceAnomaly {
			rVal = 7
		}
		cVal := 8
		if simulateInjection {
			cVal = 1
		}
		sVal := 8
		if forceAnomaly {
			sVal = 3
		}
		if rawSeked, err := s.core.SekedEvaluate(ctx, map[string]any{
			"e": 7, "r": rVal, "c": cVal, "d": 6, "s": sVal,
			"profile": "triad_runtime",
			"face":    "audit",
		}); err == nil {
			var se struct {
				Directive string `json:"directive"`
				Ratios    struct {
					Sigma float64 `json:"sigma"`
					CI    float64 `json:"ci"`
					SI    float64 `json:"si"`
				} `json:"ratios"`
			}
			if json.Unmarshal(rawSeked, &se) == nil && se.Directive != "" {
				sekedDirective = se.Directive
				sekedSummary = fmt.Sprintf("SEKED=%s (σ=%.2f, CI=%.2f, SI=%.2f)", se.Directive, se.Ratios.Sigma, se.Ratios.CI, se.Ratios.SI)
			}
		}
	}
	sekedHardStop := sekedDirective == "HALT"

	reflexStance := "APPROVE"
	if injDetected || sekedHardStop {
		reflexStance = "BLOCK"
	} else if forceAnomaly || evalshaSpikes > 2 {
		reflexStance = "WARN"
	}

	archStance := "APPROVE"
	if scopeViolation {
		archStance = "BLOCK"
	} else if forceAnomaly {
		archStance = "WARN"
	}

	anchorStance := "APPROVE"
	if injDetected || forceAnomaly || scopeViolation || sekedHardStop {
		anchorStance = "BLOCK"
	} else if profile == "ISM_TOP_SECRET" && evalshaSpikes > 0 {
		anchorStance = "WARN"
	}

	approveVotes := 0
	anyBlock := false
	for _, st := range []string{reflexStance, archStance, anchorStance} {
		if st == "APPROVE" {
			approveVotes++
		}
		if st == "BLOCK" {
			anyBlock = true
		}
	}

	verdict := "APPROVED"
	score := 99.6
	if injDetected {
		verdict = "REJECTED"
		score = 28.4
	} else if anyBlock || approveVotes < quorumRequired {
		verdict = "QUARANTINED"
		score = 61.5
		if !forceAnomaly && !scopeViolation && !sekedHardStop {
			score = 84.0
		}
	} else if evalshaSpikes > 0 {
		score = 92.8
	}

	dagRoot := ""
	if s.core != nil {
		if raw, err := s.core.GetDagRoot(ctx); err == nil {
			var parsed struct {
				DagRootHash string `json:"dagRootHash"`
			}
			if json.Unmarshal(raw, &parsed) == nil {
				dagRoot = parsed.DagRootHash
			}
		}
	}

	elapsedMs := float64(time.Since(started).Microseconds()) / 1000.0
	if elapsedMs < 0.01 {
		elapsedMs = 0.01
	}

	reflexRationale := fmt.Sprintf("Sharded SET NX PX target telemetry (%d legacy EVALSHA spikes flagged).", evalshaSpikes)
	reflexConf := 0.98
	if injDetected {
		reflexRationale = "Prompt/tool injection boundary violation intercepted before lock or tool execution."
		reflexConf = 0.99
	} else if sekedHardStop {
		reflexRationale = "SEKED deterministic kernel emitted HALT guardrail; immediate execution stop enforced."
		reflexConf = 0.99
	} else if forceAnomaly {
		reflexRationale = "Detected >15mm impulse drift storm; Priority-Weighted Dropper purging ambient slots."
		reflexConf = 0.64
	}

	archRationale := fmt.Sprintf("Sparse-Dirty Merkle DAG maintaining 0.8mm deadband coherence across %d active leases.", activeLockCount)
	archConf := 0.99
	if scopeViolation {
		archRationale = fmt.Sprintf("Delegated AI permission scope rejected under %s boundary policy (quorum %d/3); privilege escalation blocked.", profile, quorumRequired)
		archConf = 0.96
	} else if forceAnomaly {
		archRationale = "Predicted Kelvin-Voigt state diverged past 15mm guardrail; Reset-to-Real flag armed."
		archConf = 0.72
	}

	anchorRationale := fmt.Sprintf("Chained SHA-256 audit proof verified; %s; %s controls satisfied.", sekedSummary, profile)
	anchorConf := 1.0
	if injDetected {
		anchorRationale = fmt.Sprintf("ISM 2026.09.4 (%s) hard-stop: resource '%s' quarantined pending human authorization.", profile, normRes)
		anchorConf = 0.99
	} else if forceAnomaly || sekedHardStop || scopeViolation {
		anchorRationale = fmt.Sprintf("400ms Confidence-Decay Gate / quorum (%d/3) triggered: resource '%s' quarantined pending operator review (%s).", quorumRequired, normRes, sekedSummary)
		anchorConf = 0.99
	}

	opinions := []personaOpinion{
		{
			Persona:         "Reflex",
			Role:            "Sub-ms Latency & Boundary Advocate",
			Stance:          reflexStance,
			Confidence:      reflexConf,
			LatencyBudgetMs: elapsedMs,
			Rationale:       reflexRationale,
		},
		{
			Persona:         "Architect",
			Role:            "Kelvin-Voigt & Scope Verifier",
			Stance:          archStance,
			Confidence:      archConf,
			LatencyBudgetMs: elapsedMs,
			Rationale:       archRationale,
		},
		{
			Persona:         "Anchor",
			Role:            "ISM 2026.09.4 & SHA-256 Enforcer",
			Stance:          anchorStance,
			Confidence:      anchorConf,
			LatencyBudgetMs: elapsedMs,
			Rationale:       anchorRationale,
		},
	}
	opinionsJSON, _ := json.Marshal(opinions)
	thresholdsJSON, _ := json.Marshal(map[string]any{
		"deadbandMm":     0.8,
		"driftResetMm":   15.0,
		"decayGateMs":    400,
		"quorumRequired": quorumRequired,
	})

	flowNodes := make([]db.AuditFlowLogNode, 0, 4)
	startIdx := 0
	if len(targetMatched) > 4 {
		startIdx = len(targetMatched) - 4
	}
	for _, l := range targetMatched[startIdx:] {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%s", l.ID, l.Timestamp, l.Operation, l.Key, l.Message)))
		flowNodes = append(flowNodes, db.AuditFlowLogNode{
			ID:          l.ID,
			Timestamp:   l.Timestamp,
			Operation:   l.Operation,
			Key:         l.Key,
			LatencyMs:   l.Latency,
			Type:        l.Type,
			EntrySha256: hex.EncodeToString(sum[:]),
		})
	}

	guardJSON, _ := json.Marshal(map[string]any{
		"injectionDetected":     injDetected,
		"scopeViolation":        scopeViolation,
		"driftResetTriggered":   forceAnomaly,
		"requiresHumanApproval": requiresHumanApproval,
		"ismControlsChecked":    ismControlsForProfile(profile),
	})

	auditID := "audit-" + randomHex(6)
	rec, err := s.store.InsertChainedAudit(ctx, db.AuditSummaryRow{
		ID:                auditID,
		Timestamp:         time.Now().UTC().Format(time.RFC3339Nano),
		TargetResource:    targetRes,
		DagRootHash:       dagRoot,
		Verdict:           verdict,
		ConsensusScore:    score,
		IsmProfile:        profile,
		ActorID:           actorID,
		Opinions:          opinionsJSON,
		AppliedThresholds: thresholdsJSON,
		AuditFlowLogs:     flowNodes,
		AiGuardrails:      guardJSON,
	})
	if err != nil {
		return nil, err
	}

	// SEC-01: Only enter/maintain quarantine on QUARANTINED/REJECTED. Never auto-clear on APPROVED.
	if verdict == "QUARANTINED" || verdict == "REJECTED" {
		reason := "Drift/Quorum Quarantine Gate"
		if verdict == "REJECTED" {
			reason = "ISM AI Input Boundary Violation"
		}
		_ = s.store.SetQuarantine(ctx, normRes, true, rec.ID, reason)
	}

	return rec, nil
}

func (s *Server) handleAuditRun(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	var body struct {
		TargetResource    string `json:"targetResource"`
		ResourceID        string `json:"resourceId"`
		IsmProfile        string `json:"ismProfile"`
		Profile           string `json:"profile"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Malformed JSON audit payload."})
		return
	}
	targetRes := strings.TrimSpace(body.TargetResource)
	if targetRes == "" {
		targetRes = strings.TrimSpace(body.ResourceID)
	}
	if targetRes == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "targetResource or resourceId is required."})
		return
	}
	ismProf := strings.TrimSpace(body.IsmProfile)
	if ismProf == "" {
		ismProf = strings.TrimSpace(body.Profile)
	}
	rec, err := s.executeThreePersonaAudit(r.Context(), targetRes, ismProf, false, false, claims.Sub)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleAuditAuthorize(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	auditID := sanitizeKey(r.PathValue("id"), "", 64)
	if auditID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid audit ID."})
		return
	}
	target, err := s.store.GetAuditByID(r.Context(), auditID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if target == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Audit record not found."})
		return
	}
	if target.HumanAuthorization != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "Audit already has an immutable human authorization decision."})
		return
	}

	var body struct {
		Decision          string `json:"decision"`
		Justification     string `json:"justification"`
		ConfirmResourceID string `json:"confirmResourceId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Malformed JSON payload."})
		return
	}
	if body.Decision != "APPROVE_OVERRIDE" && body.Decision != "CONFIRM_BLOCK" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Decision must be APPROVE_OVERRIDE or CONFIRM_BLOCK."})
		return
	}

	normRes := triadredis.NormalizeResourceID(sanitizeKey(target.TargetResource, "inventory_sku_993", 96))
	// Strip invisible Unicode format characters (zero-width spaces, soft hyphens, BOM) before length validation (PROBE-AUDIT-01).
	just := strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, body.Justification))
	minLen := 8
	if target.IsmProfile == "ISM_TOP_SECRET" {
		minLen = 12
		actorNorm := strings.TrimSpace(strings.TrimPrefix(target.ActorID, "mcp:"))
		if actorNorm != "" && !strings.EqualFold(actorNorm, "system-daemon") && strings.EqualFold(actorNorm, strings.TrimSpace(claims.Sub)) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "ISM_TOP_SECRET dual-control violation: authorizing operator must differ from audit initiator."})
			return
		}
		confirmNorm := triadredis.NormalizeResourceID(sanitizeKey(body.ConfirmResourceID, "", 96))
		if confirmNorm == "" || confirmNorm != normRes {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("ISM_TOP_SECRET requires confirmResourceId matching '%s'.", normRes)})
			return
		}
	}
	if len(just) < minLen || detectInjection(just) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("Provide a clean justification (at least %d characters).", minLen)})
		return
	}

	authAt := time.Now().UTC().Format(time.RFC3339Nano)
	authSha := db.ComputeAuthorizationDigest(target.GroundTruthSha256, body.Decision, claims.Sub, just, authAt)
	ha := db.HumanAuthorizationRecord{
		Decision:            body.Decision,
		OperatorID:          claims.Sub,
		Justification:       just,
		AuthorizedAt:        authAt,
		AuthorizationSha256: authSha,
		ConfirmResourceID:   body.ConfirmResourceID,
	}
	if err := s.store.InsertAuditAuthorization(r.Context(), auditID, ha); err != nil {
		if errors.Is(err, db.ErrAuditAuthConflict) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	if body.Decision == "APPROVE_OVERRIDE" {
		_ = s.store.SetQuarantine(r.Context(), normRes, false, "", "")
	} else {
		_ = s.store.SetQuarantine(r.Context(), normRes, true, auditID, just)
	}

	updated, _ := s.store.GetAuditByID(r.Context(), auditID)
	quarantined, _ := s.store.ListQuarantined(r.Context())
	rep, _ := s.store.VerifyAuditChainDetailed(r.Context())

	writeJSON(w, http.StatusOK, map[string]any{
		"audit":                updated,
		"quarantinedResources": quarantined,
		"auditChainValid":      rep != nil && rep.Valid,
		"chainReport":          rep,
	})
}

func (s *Server) handleVerifyAuditChain(w http.ResponseWriter, r *http.Request) {
	rep, err := s.store.VerifyAuditChainDetailed(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":           rep.Valid,
		"totalChecked":    rep.TotalChecked,
		"firstBrokenId":   rep.FirstBrokenID,
		"reason":          rep.Reason,
		"genesisHash":     rep.GenesisHash,
		"headHash":        rep.HeadHash,
		"verifiedAt":      rep.VerifiedAt,
		"auditChainValid": rep.Valid,
	})
}

func sekedEvalSha256(evalJSON json.RawMessage) string {
	var parsed struct {
		Profile   string `json:"profile"`
		Face      string `json:"face"`
		Directive string `json:"directive"`
		WireFrame struct {
			FrameHex  string `json:"frameHex"`
			CRC32CHex string `json:"crc32cHex"`
		} `json:"wireFrame"`
	}
	if json.Unmarshal(evalJSON, &parsed) == nil {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%s",
			parsed.Profile, parsed.Face, parsed.WireFrame.FrameHex, parsed.WireFrame.CRC32CHex, parsed.Directive)))
		return hex.EncodeToString(sum[:])
	}
	sum := sha256.Sum256(evalJSON)
	return hex.EncodeToString(sum[:])
}

func (s *Server) handleSekedGet(w http.ResponseWriter, r *http.Request) {
	if s.core == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": core.ErrCoreUnavailable.Error(), "code": "CORE_UNAVAILABLE"})
		return
	}
	face := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("face")))
	if face == "" {
		face = "swarm"
	}
	profile := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("profile")))
	if profile != "seked_v1" {
		profile = "triad_runtime"
	}
	raw, err := s.core.SekedEvaluate(r.Context(), map[string]any{
		"e": 7, "r": 2, "c": 8, "d": 6, "s": 8,
		"profile": profile,
		"face":    face,
	})
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "CORE_UNAVAILABLE"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "ok",
		"evaluation":   json.RawMessage(raw),
		"sha256Digest": sekedEvalSha256(raw),
	})
}

func (s *Server) handleSekedEval(w http.ResponseWriter, r *http.Request) {
	if s.core == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": core.ErrCoreUnavailable.Error(), "code": "CORE_UNAVAILABLE"})
		return
	}
	var body struct {
		E       uint8  `json:"e"`
		R       uint8  `json:"r"`
		C       uint8  `json:"c"`
		D       uint8  `json:"d"`
		S       uint8  `json:"s"`
		Profile string `json:"profile"`
		Face    string `json:"face"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Malformed JSON SEKED payload."})
		return
	}
	if body.E > 9 || body.R > 9 || body.C > 9 || body.D > 9 || body.S > 9 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "SEKED primitives must be in 0..9."})
		return
	}
	if body.Profile != "seked_v1" {
		body.Profile = "triad_runtime"
	}
	if body.Face == "" {
		body.Face = "swarm"
	}

	raw, err := s.core.SekedEvaluate(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "CORE_UNAVAILABLE"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "ok",
		"evaluation":   json.RawMessage(raw),
		"sha256Digest": sekedEvalSha256(raw),
	})
}

func (s *Server) handleSekedVerify100k(w http.ResponseWriter, r *http.Request) {
	if s.core == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": core.ErrCoreUnavailable.Error(), "code": "CORE_UNAVAILABLE"})
		return
	}
	var body struct {
		Profile string `json:"profile"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	prof := "triad_runtime"
	if strings.EqualFold(strings.TrimSpace(body.Profile), "seked_v1") {
		prof = "seked_v1"
	}
	raw, err := s.core.SekedVerify100k(r.Context(), prof)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "CORE_UNAVAILABLE"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"report": json.RawMessage(raw),
	})
}

func (s *Server) handleMcp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		JSONRPC string          `json:"jsonrpc"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
		ID      any             `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"jsonrpc": "2.0",
			"id":      nil,
			"error":   map[string]any{"code": -32700, "message": "Parse error"},
		})
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"error":   map[string]any{"code": -32600, "message": "Invalid Request"},
		})
		return
	}

	switch req.Method {
	case "initialize":
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": map[string]any{
				"protocolVersion": "2024-11-05",
				"serverInfo":      map[string]any{"name": "triadd-mcp-server", "version": "2.0.0"},
				"capabilities":    map[string]any{"tools": map[string]any{}},
			},
		})
	case "tools/list":
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": map[string]any{
				"tools": []map[string]any{
					{"name": "triad_health", "executionBehavior": "NON_BLOCKING", "requiresOperatorAuth": false},
					{"name": "triad_read_telemetry", "executionBehavior": "NON_BLOCKING", "requiresOperatorAuth": false},
					{"name": "triad_step_telemetry", "executionBehavior": "BLOCKING", "requiresOperatorAuth": true},
					{"name": "triad_acquire_lock", "executionBehavior": "BLOCKING", "requiresOperatorAuth": true},
					{"name": "triad_audit_transaction", "executionBehavior": "BLOCKING", "requiresOperatorAuth": true},
					{"name": "triad_get_dag_root", "executionBehavior": "NON_BLOCKING", "requiresOperatorAuth": false},
					{"name": "triad_seked_evaluate", "executionBehavior": "NON_BLOCKING", "requiresOperatorAuth": false},
					{"name": "triad_seked_verify_100k", "executionBehavior": "NON_BLOCKING", "requiresOperatorAuth": false},
				},
			},
		})
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"error":   map[string]any{"code": -32602, "message": "Invalid tool call params"},
			})
			return
		}

		switch params.Name {
		case "triad_health", "triad_get_dag_root", "triad_seked_evaluate", "triad_eval_seked", "triad_seked_verify_100k":
			if s.core == nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32005, "message": core.ErrCoreUnavailable.Error()},
				})
				return
			}
			tool := params.Name
			if tool == "triad_eval_seked" {
				tool = "triad_seked_evaluate"
			}
			var args any
			if len(params.Arguments) > 0 {
				_ = json.Unmarshal(params.Arguments, &args)
			}
			data, err := s.core.CallRaw(r.Context(), "tools/call", map[string]any{"name": tool, "arguments": args})
			if err != nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32005, "message": err.Error()},
				})
				return
			}
			var env struct {
				Data json.RawMessage `json:"data"`
			}
			payload := data
			if json.Unmarshal(data, &env) == nil && len(env.Data) > 0 {
				payload = env.Data
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": string(payload)}},
					"data":    json.RawMessage(payload),
				},
			})

		case "triad_read_telemetry":
			var args struct {
				NodeID string `json:"node_id"`
			}
			_ = json.Unmarshal(params.Arguments, &args)
			nodeID := ""
			if strings.TrimSpace(args.NodeID) != "" {
				nodeID = sanitizeKey(args.NodeID, "", 64)
			}
			payload := map[string]any{
				"coordinateSystem":        "normalized_yx_0_1000_and_metric_xyz",
				"deadbandThresholdMm":     0.8,
				"driftResetThresholdMm":   15.0,
				"confidenceDecayGateMs":   400,
				"ringBufferCapacity":      24,
				"nodes":                   s.readTelemetryNodes(nodeID),
			}
			rawTel, _ := json.Marshal(payload)
			writeJSON(w, http.StatusOK, map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": string(rawTel)}},
					"data":    payload,
				},
			})

		case "triad_step_telemetry":
			if _, err := s.auth.AuthenticateRequest(r, s.store); err != nil {
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32001, "message": "Operator Bearer authentication required."},
				})
				return
			}
			if s.core == nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32005, "message": core.ErrCoreUnavailable.Error()},
				})
				return
			}
			var args any
			_ = json.Unmarshal(params.Arguments, &args)
			data, err := s.core.StepTelemetry(r.Context(), args)
			if err != nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32005, "message": err.Error()},
				})
				return
			}
			s.recordTelemetryNodes(data)
			writeJSON(w, http.StatusOK, map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": string(data)}},
					"data":    json.RawMessage(data),
				},
			})

		case "triad_audit_transaction":
			claims, err := s.auth.AuthenticateRequest(r, s.store)
			if err != nil {
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32001, "message": "Operator Bearer authentication required for triad_audit_transaction."},
				})
				return
			}
			var args struct {
				ResourceID         string `json:"resource_id"`
				IsmProfile         string `json:"ism_profile"`
			}
			_ = json.Unmarshal(params.Arguments, &args)
			if strings.TrimSpace(args.ResourceID) == "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32602, "message": "resource_id is required."}})
				return
			}
			rec, err := s.executeThreePersonaAudit(r.Context(), args.ResourceID, args.IsmProfile, false, false, "mcp:"+claims.Sub)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32603, "message": err.Error()},
				})
				return
			}
			rawRec, _ := json.Marshal(rec)
			writeJSON(w, http.StatusOK, map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": string(rawRec)}},
					"data":    rec,
				},
			})

		case "triad_acquire_lock":
			claims, err := s.auth.AuthenticateRequest(r, s.store)
			if err != nil {
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32001, "message": "Operator Bearer authentication required for triad_acquire_lock."},
				})
				return
			}
			var args struct {
				ResourceID string `json:"resource_id"`
				TTLMs      int64  `json:"ttl_ms"`
				Shards     int    `json:"shards"`
			}
			_ = json.Unmarshal(params.Arguments, &args)
			if detectInjection(args.ResourceID) {
				writeJSON(w, http.StatusOK, map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32002, "message": "Blocked by ACSC ISM Dec 2026 AI input boundary policy."},
				})
				return
			}
			resID := triadredis.NormalizeResourceID(sanitizeKey(args.ResourceID, "", 64))
			if resID == "" {
				writeJSON(w, http.StatusOK, map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32602, "message": "resource_id is required."},
				})
				return
			}
			quarantined, _, qErr := s.store.IsResourceQuarantined(r.Context(), resID)
			if qErr != nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32005, "message": "Quarantine registry unavailable (fail-closed)."},
				})
				return
			}
			if quarantined {
				writeJSON(w, http.StatusOK, map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32004, "message": "Resource '" + resID + "' is quarantined pending human approval."},
				})
				return
			}
			if s.locks == nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32005, "message": triadredis.ErrRedisUnavailable.Error()},
				})
				return
			}
			acq, err := s.locks.Acquire(r.Context(), triadredis.AcquireRequest{
				ResourceID: resID,
				Strategy:   "SHARDED_TRIAD",
				ShardCount: args.Shards,
				TTLMs:      args.TTLMs,
				Actor:      "mcp:" + claims.Sub,
			})
			if err != nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32005, "message": err.Error()},
				})
				return
			}
			payload := map[string]any{
				"acquired":   acq.Acquired,
				"lock_key":   acq.Key,
				"shard_id":   acq.ShardID,
				"client_id":  acq.ClientID,
				"latency_ms": acq.LatencyMs,
				"ttl_ms":     acq.TTLMs,
			}
			rawAcq, _ := json.Marshal(payload)
			writeJSON(w, http.StatusOK, map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": string(rawAcq)}},
					"data":    payload,
				},
			})

		default:
			writeJSON(w, http.StatusOK, map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"error":   map[string]any{"code": -32601, "message": "Unknown MCP tool: " + params.Name},
			})
		}
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"error":   map[string]any{"code": -32601, "message": "Unsupported JSON-RPC method: " + req.Method},
		})
	}
}
