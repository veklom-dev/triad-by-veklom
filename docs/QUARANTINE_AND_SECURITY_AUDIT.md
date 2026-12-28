# Triad by Veklom — Quarantine Architecture & Security Remediation Audit

**Document Scope:** Technical audit and remediation record for the Triad Platform / SEKED Universal Governance Kernel  
**Compliance Baseline:** ACSC Information Security Manual (ISM) December 2026 (`ACSC ISM Dec 2026 (2026-12 / OSCAL 2026.09.4 baseline)`)  
**Integrity Mode:** Fail-closed production architecture (zero simulated fallbacks, zero hardcoded secrets)

---

## 1. Quarantine Architecture & Operational Semantics

### 1.1 What Is Quarantined

Quarantine targets normalized **operational resource identifiers** (`normalizedRes` / `resourceId`), not individual Redis shard keys. Normalization strips any `lock:` prefix and trailing `:b<shard>` suffix so that quarantining a resource blocks acquisition across **all** Redis hash shards (`b0..bN`):

- **Audit normalization:** `normalizeResourceName(val)` in `server/auditLedger.ts` (`val.replace(/^lock:/, '').replace(/:b\d+$/, '')`)
- **Lock-layer normalization:** `normalizeLockResourceId(raw)` in `server/redisLocks.ts` (`raw.trim().replace(/^lock:/, '').replace(/:b\d+$/, '')`)
  - Example: `lock:inventory_sku_993:b2` -> `inventory_sku_993`
  - Example: `lock:payment_charge:115:b1` -> `payment_charge:115`

**State Persistence & Visibility:**
- **In-memory active set:** `quarantinedResources = new Set<string>(loadQuarantinedFromDb())` initialized inside `createTriadApp()` (`server.ts`).
- **SQLite WAL durable table:** `quarantined_resources(resource_id TEXT PRIMARY KEY, reason TEXT NOT NULL, audit_id TEXT, quarantined_at TEXT NOT NULL)` (`SCHEMA_V1_SQL` in `server/db.ts`).
  - Hydrated on startup via `loadQuarantinedFromDb()` (`server/db.ts`, `server.ts`).
  - Mutated via parameterized `setQuarantineInDb(resourceId, quarantined, auditId, reason)` (`server/db.ts`).
  - Preserved across transient log flushes: `DELETE /api/logs` (`server.ts`) -> `flushTransientDbTables()` (`server/db.ts`) clears only `telemetry_logs` and `active_locks`, leaving `quarantined_resources`, `audit_ledger`, and `audit_authorizations` intact.
- **API & Console Surfaces:**
  - `GET /api/health` (`server.ts`): reports `quarantinedCount: quarantinedResources.size`.
  - `GET /api/logs`, `GET /api/logs?view=locks`, `GET /api/logs?view=audits` (`server.ts`): returns `quarantinedResources: Array.from(quarantinedResources)`.
  - `POST /api/audit/:id/authorize` (`server.ts`): returns updated `quarantinedResources`.
  - Web Console (`src/App.tsx` `quarantinedResources` state; `src/components/WorkstationDrawer.tsx` Audit tab): displays quarantined resource count and arms the Human-in-the-Loop Authorization Gate UI.

---

### 1.2 What Quarantine Means Operationally

When `quarantinedResources.has(resourceId)` is `true`, Triad enforces fail-closed containment across all mutating control planes:

1. **HTTP Lock Acquisition Blocked (`HTTP 423 Locked`):**
   - `POST /api/locks/acquire` (`server.ts`) authenticates the operator (`requireOperatorAuth`), checks `detectInjectionPayload(rawResInput)`, normalizes `resourceId`, and immediately checks `quarantinedResources.has(resourceId)`.
   - If quarantined, it returns **HTTP `423 Locked`** with `{ acquired: false, quarantined: true, resourceId, error: "Resource '<resourceId>' is quarantined pending human operator authorization." }` before touching `RedisLockService.acquire()` or cumulative lock counters.
2. **MCP Tool Execution Blocked (JSON-RPC `-32004`):**
   - `POST /api/mcp` handling `tools/call` for `triad_acquire_lock` (`server.ts`) authenticates the operator (`getAuthenticatedOperator` -> `-32001` / HTTP `401`), checks `detectInjectionPayload(rawRes)` (`-32002`), normalizes `resourceId`, and checks `quarantinedResources.has(resourceId)`.
   - If quarantined, it returns JSON-RPC error code **`-32004`** (`Resource '<resourceId>' is quarantined pending human approval.`) without invoking `redisLocks.acquire()`.
3. **Telemetry Ingestion Isolation:**
   - `POST /api/logs` (`server.ts`) is strictly limited to telemetry log ingestion (`pushServerLog` + `recordHistoryLatencySample`) and cannot create, overwrite, or delete lock records.
4. **Human Authorization Gate Armed:**
   - The triggering `AuditRecord` sets `aiGuardrails.requiresHumanApproval = true` inside `runThreePersonaAudit()` (`server/auditLedger.ts`) and awaits an immutable signed operator decision at `POST /api/audit/:id/authorize`.

---

### 1.3 How Resources Enter and Exit Quarantine

#### Quarantine Entry
Resources enter quarantine via `runThreePersonaAudit(input)` (`server/auditLedger.ts`), invoked by:
- Authenticated `POST /api/audit` (`server.ts`) / CLI `triad audit run` (`cli/triad.ts`)
- Authenticated MCP tool `triad_audit_transaction` (`server.ts`)
- Automatic security-audit logging when injection is intercepted in `POST /api/logs` or `POST /api/locks/acquire` (`server.ts`)

Within `runThreePersonaAudit()`:
1. **Scoped Telemetry Inspection:** `targetMatchedLogs` filters `input.recentLogs` strictly to entries matching `normalizedRes` or `input.targetResource` (eliminating cross-resource poisoning).
2. **Guardrail & Policy Evaluation:**
   - `injectionDetected`: `simulateInjection || detectInjectionPayload(targetResource) || detectInjectionPayload(actorId) || targetMatchedLogs.some(...)`.
   - `scopeViolation`: `injectionDetected || (safeProfile === 'ISM_TOP_SECRET' && activeLockCount > maxLocksAllowed)` (`maxLocksAllowed = 8` for `ISM_TOP_SECRET`, `64` otherwise).
   - `driftResetTriggered`: `forceAnomaly` (>15.0mm drift reset / confidence-decay gate).
   - `sekedHardStop`: `input.sekedDirective === 'HALT'` (obtained from `engineBridge.sekedEvaluate()` when `triad-core-mcp` is ready).
3. **3-Persona Consensus (`Reflex`, `Architect`, `Anchor`):**
   - `Reflex` votes `'BLOCK'` on `injectionDetected || sekedHardStop`.
   - `Architect` votes `'BLOCK'` on `scopeViolation`.
   - `Anchor` votes `'BLOCK'` on `injectionDetected || forceAnomaly || scopeViolation || sekedHardStop`.
   - Under `ISM_TOP_SECRET`, `appliedThresholds.quorumRequired` is locked to `3` (unanimous).
4. **Verdict & State Transition:**
   - `verdict = 'REJECTED'` if `injectionDetected`.
   - `verdict = 'QUARANTINED'` if any persona votes `'BLOCK'` or `approveVotes < appliedThresholds.quorumRequired`.
   - **SEC-01 Non-Clearing Invariant:** Only `verdict === 'QUARANTINED' || verdict === 'REJECTED'` calls `input.quarantinedResources.add(normalizedRes)` and `setQuarantineInDb(...)`. An `'APPROVED'` verdict **never** removes a resource from `quarantinedResources`.

#### Quarantine Exit (Strict Human Authorization Gate)
The **only** exit path from quarantine is an authenticated operator decision via `POST /api/audit/:id/authorize` (`server.ts`), executed by `authorizeAuditOverride()` (`server/auditLedger.ts`), surfaced in the UI (`WorkstationDrawer.tsx` -> `handleAuthorizeAudit` in `src/App.tsx`) and CLI (`triad audit authorize` in `cli/triad.ts`):

1. **Operator Authentication:** `requireOperatorAuth(req, res, kms)` enforces a valid KMS-signed Bearer token (`admin` role, HTTP `401`/`403`).
2. **Target Lookup & Immutability Check:** `getAuditByIdFromDb(auditId)` queries SQLite `audit_ledger` directly (not a bounded in-memory slice). If `targetAudit.humanAuthorization` or a row in `audit_authorizations` already exists, `authorizeAuditOverride()` / `insertAuditAuthorizationToDb()` rejects with **HTTP `409 Conflict`** (`AuditAuthorizationConflictError`).
3. **Justification Validation:** Requires `decision` in `{'APPROVE_OVERRIDE', 'CONFIRM_BLOCK'}` and a clean justification string (`!detectInjectionPayload(justification)`) of at least **8 characters** (`STANDARD` / `ISM_SECRET`) or **12 characters** (`ISM_TOP_SECRET`).
4. **TOP SECRET Dual-Control & Resource Confirmation:** When `targetAudit.ismProfile === 'ISM_TOP_SECRET'`:
   - `normalizeActorIdentity(targetAudit.actorId)` must differ from `normalizeActorIdentity(input.operatorId)` (when `actorId !== 'system-daemon'`), otherwise **HTTP `403 Forbidden`** is returned.
   - `confirmResourceId` must be supplied and normalize to `normalizedRes`, otherwise **HTTP `400 Bad Request`** is returned.
5. **Cryptographic Digest & Atomic Append-Only Persistence:**
   - `computeAuthorizationDigest()` computes `authorizationSha256 = SHA256(groundTruthSha256|decision|operatorId|justification|authorizedAt)`.
   - If `audit_hmac` is configured on `KeyProvider`, `kms.signHmacSha256('audit_hmac', "${groundTruthSha256}|${authorizationSha256}")` records `kmsHmacHex`.
   - `insertAuditAuthorizationToDb()` (`server/db.ts`) runs inside `BEGIN IMMEDIATE` to insert into `audit_authorizations` (`audit_id UNIQUE`, `authorization_sha256 UNIQUE`, `FOREIGN KEY (audit_id) REFERENCES audit_ledger(id)`) and conditionally update `audit_ledger` (`WHERE id = ? AND human_authorization_json IS NULL`).
6. **Quarantine Release or Confirmation:**
   - `APPROVE_OVERRIDE`: removes `normalizedRes` from `quarantinedResources` and deletes its row via `setQuarantineInDb(normalizedRes, false)`.
   - `CONFIRM_BLOCK`: retains `normalizedRes` in `quarantinedResources` and updates `setQuarantineInDb(normalizedRes, true, targetAudit.id, justification)`.
   - Returns updated `audit`, `quarantinedResources`, and a fresh `verifyAuditChainDetailed()` report.

---

### 1.4 Why Quarantine Exists

Quarantine implements fail-closed containment for autonomous robotics, high-concurrency financial ledgers, and AI agent tool execution in accordance with ACSC ISM December 2026 (`ism-principle-pro-01`, `ism-principle-det-01`, `ism-principle-res-01`, `ism-1997`–`ism-2004`, `ism-1617`). When an input boundary violation (prompt/script/operator injection), delegated scope violation, SEKED `HALT` directive, or >15.0mm Kelvin-Voigt digital-twin drift fault occurs, quarantine freezes distributed lock acquisition (`HTTP 423` / MCP `-32004`) across every shard of the affected resource so neither autonomous AI agents nor competing microservices can mutate shared state until an authenticated human operator inspects the SHA-256 chained audit ledger and cryptographically signs an immutable override.

---

## 2. Before-and-After Security Remediation Log (`SEC-01` – `SEC-08`)

| ID | Affected Files & Symbols | Pre-Remediation Defect (Before) | Implemented Remediation (After) |
| :--- | :--- | :--- | :--- |
| **SEC-01** | `server.ts` (`POST /api/audit`, `POST /api/audit/:id/authorize`, `GET /api/logs?view=audits`), `server/auditLedger.ts` (`runThreePersonaAudit`, `authorizeAuditOverride`), `server/db.ts` (`insertAuditAuthorizationToDb`, `getAuditsPaginatedFromDb`) | `POST /api/audit` was unauthenticated (defaulting to `operator-preview`); `APPROVED` verdicts inside `runThreePersonaAudit()` unconditionally deleted `normalizedRes` from `quarantinedResources` (allowing unauthenticated quarantine bypass); injection scan read global `serverLogs.slice(-15)` causing cross-resource poisoning; `authorize` searched only a 500-item in-memory array and could overwrite prior human authorizations. | 1. Enforced `requireOperatorAuth` (`401`/`403`) on `POST /api/audit` and `POST /api/audit/:id/authorize`.<br>2. Removed quarantine auto-clear from `runThreePersonaAudit()`; quarantined resources remain locked across `APPROVED` audits.<br>3. Scoped `detectInjectionPayload()` in `runThreePersonaAudit()` strictly to `targetResource`, `actorId`, and `targetMatchedLogs` matching `normalizedRes`.<br>4. Moved audit lookup and cursor pagination (`getAuditsPaginatedFromDb`, `getAuditByIdFromDb`) to SQLite `audit_ledger` (unbounded past 500 rows).<br>5. Enforced immutable append-only `audit_authorizations` (`409` on overwrite) plus `ISM_TOP_SECRET` dual-control, `confirmResourceId` match, and >=12-char justification. |
| **SEC-02** | `server.ts` (`POST /api/logs`, `DELETE /api/logs`), `server/auditLedger.ts` (`detectInjectionPayload`), `server/db.ts` (`flushTransientDbTables`) | Unauthenticated `POST /api/logs` could overwrite `serverActiveLocks`, delete active locks via `type: "expired"` or `operation: "DEL"`, and inject poisoned telemetry into DAG/log buffers. | 1. Enforced `requireOperatorAuth` (`401`/`403`) on `POST /api/logs` and `DELETE /api/logs`.<br>2. Removed all lock creation, overwrite, and `DEL`/`expired` deletion logic from `POST /api/logs`; lock mutations occur solely through `/api/locks/acquire`, `/api/locks/renew`, `/api/locks/release`, and `DELETE /api/logs/lock/:key`.<br>3. Validated every telemetry item in the batch (`1..100`) with `detectInjectionPayload()` before state mutation, rejecting violations with HTTP `403` and writing an immutable security audit record. |
| **SEC-03** | `server.ts` (`POST /api/locks/acquire`, `POST /api/locks/renew`, `POST /api/locks/release`, `DELETE /api/logs/lock/:key`, `GET /api/locks/status/:key`), `server/redisLocks.ts` (`RedisLockService`) | `POST /api/locks/acquire` was unauthenticated while MCP `triad_acquire_lock` required auth; lock state relied on in-memory `serverActiveLocks` fallback; lacked `POST /api/locks/release` parity. | Enforced `requireOperatorAuth` (`401`) on `POST /api/locks/acquire` and operator auth OR constant-time verified `X-Lock-Owner` / `clientId` ownership token on `POST /api/locks/renew`, `POST /api/locks/release`, and `DELETE /api/logs/lock/:key`. Quarantine gate (`423`) executes prior to real deterministic sharded Redis `SET ... NX PX` / Lua `renew.lua` / `release.lua`, failing closed with HTTP `503` (`REDIS_UNAVAILABLE`) when Redis is unreachable. |
| **SEC-04** | `server/auditLedger.ts` (`verifyAuditChainDetailed`, `verifyAuditChain`), `server/db.ts` (`SCHEMA_V2_SQL`, `insertAuditToDb`, `streamAuditsForVerifyFromDb`) | `serverAudits` was capped at 500 records in memory; `verifyAuditChain()` compared the oldest in-memory entry to `AUDIT_GENESIS_HASH`, permanently failing at record #501; `prevAuditSha256` was read outside a write transaction; `SCHEMA_V1_SQL` lacked v2 integrity tables. | 1. Implemented chunked full-table streaming verification in `verifyAuditChainDetailed(batchSize = 500)` via `streamAuditsForVerifyFromDb(afterSeq, safeBatch)` verifying every row from `AUDIT_GENESIS_HASH` across 1,000+ / 100,000+ rows with bounded memory.<br>2. Moved `SELECT ground_truth_sha256 ... ORDER BY seq DESC LIMIT 1` and digest computation inside `BEGIN IMMEDIATE` in `insertAuditToDb()`, backed by `UNIQUE INDEX idx_audit_prev_sha ON audit_ledger(prev_audit_sha256)`.<br>3. Verified ascending `seq`, `prevAuditSha256`, `groundTruthSha256`, and `authorizationSha256` cross-checked against `audit_authorizations`.<br>4. Added idempotent `SCHEMA_V2_SQL` migration (`schema_migrations` version `2`: `license_grants`, `audit_authorizations`, `auth_lockout`, `idx_audit_prev_sha`). |
| **SEC-05** | `server/auth.ts` (`normalizeIp`, `parseTrustedProxies`, `isTrustedProxyIp`, `getClientIp`, `resolveTrustedHostAndProto`, `isAllowedOrigin`), `server/discovery.ts` (`resolveSafeOrigin`) | `getClientIp()` and `resolveSafeOrigin()` unconditionally trusted `X-Forwarded-For`, `X-Forwarded-Host`, and `X-Forwarded-Proto`, enabling rate-limit evasion and CORS/origin spoofing. | Normalized socket peer IPs (stripping `::ffff:` IPv4-mapped prefix) and parsed `TRIAD_TRUSTED_PROXIES` (empty by default = trust no proxies) using `net.BlockList`. Only when the direct TCP peer matches `TRIAD_TRUSTED_PROXIES` does `getClientIp()` extract the rightmost untrusted `net.isIP()`-valid address from `X-Forwarded-For` and `resolveTrustedHostAndProto()` / `resolveSafeOrigin()` honor `X-Forwarded-Host` / `X-Forwarded-Proto`. |
| **SEC-06** | `server/rateLimit.ts` (`SlidingWindowRateLimiter`), `server/auth.ts` (`claimInitialOperator`, `authenticateOperator`, `runDummyScryptCheck`, `validatePasscodeComplexity`), `server.ts` (`POST /api/auth/setup`, `POST /api/auth/login`, `POST /api/auth/logout`) | Unbounded `Map` (`rateLimitBuckets`) risked memory-exhaustion DoS; login throttling was per-IP only without per-operator lockout; unconfigured/missing-user login returned faster than scrypt checks; `POST /api/auth/setup` lacked concurrency atomicity; `POST /api/auth/logout` lacked auth enforcement. | 1. Extracted `SlidingWindowRateLimiter` (`maxBuckets = 10_000`, periodic expired-entry purge, deterministic oldest/LRU eviction preserving `size <= maxBuckets`).<br>2. Added persisted per-operator exponential lockout (`auth_lockout`, 5 failed attempts -> 15m base lockout) via `recordAuthFailureInDb()`.<br>3. Added `runDummyScryptCheck()` timing equalization and atomic `POST /api/auth/setup` (`claimMutex` + `INSERT ... ON CONFLICT(id) DO NOTHING`, `409` on duplicate claim, `MIN_PASSCODE_LENGTH = 12` per ISM-1559).<br>4. Enforced `requireOperatorAuth` (`401`) on `POST /api/auth/logout` with persistent `revoked_tokens` revocation. |
| **SEC-07** | `server/kms.ts` (`EnvKeyProvider`, `HttpKmsProvider`, `Pkcs11HsmProvider`, `initGlobalKeyProvider`), `server/auth.ts` (`verifySignedLicenseToken`, `UNPROVISIONED_LICENSE_STATE`), `server.ts` (`bootstrap`, `POST /api/license/validate`), `src/App.tsx`, `src/components/LicenseModal.tsx` | Ephemeral `SESSION_SIGNING_SECRET` runtime fallback; hardcoded `LICENSE_CATALOG` keys in server and client bundles; `seedInitialState()`, `seedBaselineHistory()`, and `initNodeSnapshots()` fabricated fake locks/history/audits on boot; unauthenticated license downgrade vector. | 1. Removed `SESSION_SIGNING_SECRET` fallback and removed `LICENSE_CATALOG` from server and client.<br>2. Implemented fail-closed `KeyProvider` (`server/kms.ts`) rejecting missing providers, <256-bit keys, and weak/repeating patterns before port binding.<br>3. Replaced static keys with KMS-signed entitlement tokens persisted in `license_grants`; `POST /api/license/validate` enforces `requireOperatorAuth` once operator auth is configured.<br>4. Removed `seedInitialState()`, `seedBaselineHistory()`, `initNodeSnapshots()`, and browser `Math.random()` / 20Hz orbital wave generators (`src/App.tsx`, `src/engine/triadCore.ts`) — server boots with clean empty-genesis state (`auditChainValid = true`). |
| **SEC-08** | `server.ts` (CSP middleware, CORS `isAllowedOrigin`, `parseServerPort`), `index.html` | CSP allowed `'unsafe-inline'` scripts and external `fonts.googleapis.com` / `fonts.gstatic.com`; `index.html` leaked telemetry to Google Fonts CDN; `PORT` was hardcoded to `3000`. | 1. Removed Google Fonts `<link>` tags from `index.html` and tightened CSP to `font-src 'self'`, `style-src 'self' 'unsafe-inline'`, and `script-src 'self'` (zero `'unsafe-inline'` scripts) in `NODE_ENV=production`.<br>2. Enforced `isAllowedOrigin()` against `TRIAD_ALLOWED_ORIGINS` and trusted-proxy-resolved host.<br>3. Replaced hardcoded `3000` with `parseServerPort(process.env.PORT)` validating integer bounds `1..65535`. |
