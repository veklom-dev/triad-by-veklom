# Triad by Veklom — Production Onboarding & Deployment Guide

This guide covers toolchain provisioning, fail-closed KMS/HSM and Redis setup, native binary compilation, and the end-to-end onboarding lifecycle for **Triad by Veklom** (`server.ts`, `triad-core`, `triadd`, `cli/triad.ts`, and the Web Console).

---

## 1. Toolchain & Infrastructure Prerequisites

| Component | Minimum Version | Purpose & Repository Path |
| :--- | :--- | :--- |
| **Node.js** | `>= 22.x` | Express API/SSE gateway (`server.ts`), built-in `node:sqlite` (`DatabaseSync`), `node:test`, `node:crypto`, and `cli/triad.ts`. |
| **Rust (`cargo` / `rustc`)** | `>= 1.78` | Compiles `triad-core` (`triad-core/Cargo.toml`) producing the stdio JSON-RPC 2.0 daemon binary `triad-core-mcp` (Kelvin-Voigt twin, BLAKE3 Sparse-Dirty Merkle DAG, SEKED 23B/CRC32C/100k gate). |
| **Go (`go`)** | `>= 1.22` | Compiles native `triadd` daemon (`triadd/cmd/triadd`) and native `triad` CLI (`triadd/cmd/triad`). |
| **Redis** | `>= 6.2.0` | Distributed atomic lock keyspace (`lock:<res>:b<shard>` + `lockmeta:<res>:b<shard>`). Must run with `--maxmemory-policy noeviction`, `--appendonly yes`, `--requirepass`, and TLS (`rediss://`) for SECRET/TOP SECRET deployments. |

### 1.1 Build All Components

1. **Node Dependencies, Typecheck & Production Bundle:**
   ```bash
   npm install
   npm run lint
   npm run build
   ```
   `npm run build` outputs the frontend bundle (`dist/`) and server bundle (`dist/server.cjs`) with zero `.aistudio/` prototype artifacts and zero external CDN font dependencies.

2. **Compile Rust Engine (`triad-core-mcp`):**
   ```bash
   cargo test --manifest-path triad-core/Cargo.toml
   cargo build --release --manifest-path triad-core/Cargo.toml
   ```
   Binary output: `triad-core/target/release/triad-core-mcp` (or `.exe` on Windows). Set `TRIAD_CORE_BIN` if placed elsewhere; `server/engineBridge.ts` checks `TRIAD_CORE_BIN`, `./triad-core/target/release/triad-core-mcp`, and `./bin/triad-core-mcp`.

3. **Compile Go Native Daemon & CLI (`triadd` / `triad`):**
   ```bash
   cd triadd
   go test ./...
   go build -o ../bin/triadd ./cmd/triadd
   go build -o ../bin/triad ./cmd/triad
   cd ..
   ```

4. **Provision Hardened Redis (`redis-lock-module/docker-compose.yml`):**
   ```bash
   export REDIS_PASSWORD="$(openssl rand -hex 32)"
   docker compose -f redis-lock-module/docker-compose.yml up -d
   ```
   The container binds `127.0.0.1:6379` with `--appendonly yes --maxmemory-policy noeviction --requirepass "$REDIS_PASSWORD"`. For SECRET/TOP SECRET production topologies, terminate TLS (`rediss://`) with `REDIS_TLS_REJECT_UNAUTHORIZED=true` (default).

---

## 2. KMS / HSM Configuration & Fail-Closed Startup Rules

Triad rejects hardcoded secrets and runtime fallback keys. Before `bootstrap()` (`server.ts`) binds `PORT`, `initGlobalKeyProvider(process.env)` (`server/kms.ts`) initializes `TRIAD_KMS_PROVIDER` and **exits non-zero** if configuration is missing or weak.

### 2.1 Supported `TRIAD_KMS_PROVIDER` Modes

#### Mode A: `env-kms` (Externalized Secret / KMS-Injected Keys)
Suitable when a secret manager (Kubernetes Secrets, Vault Agent, AWS/GCP Secret Manager) injects high-entropy key material via environment variables:
- `TRIAD_KMS_PROVIDER=env-kms`
- `TRIAD_SESSION_HMAC_KEY`: Minimum 32 bytes (256-bit) encoded as hex (>=64 hex chars), base64, or base64url (>=43 chars). Used for operator Bearer token signing (`session_hmac`).
- `TRIAD_LICENSE_VERIFY_KEY`: Either >=32-byte HMAC key or an **Ed25519 SPKI PEM public key** (`-----BEGIN PUBLIC KEY-----...`). Used to verify KMS-signed entitlement tokens (`license_verify`).
- `TRIAD_AUDIT_HMAC_KEY` *(optional)*: >=32-byte HMAC key used to sign `kmsHmacHex` on human override authorizations (`audit_hmac`).

*Fail-closed key validation (`decodeKmsSecretKey` / `assertStrongKeyMaterial` in `server/kms.ts`):* Rejects keys < 32 decoded bytes, keys with < 8 unique byte values, repeating 4-byte patterns, or weak substrings (`changeme`, `default`, `example`, `placeholder`, `insecure`, `test-secret`, `dummy`, `password`, etc.).

#### Mode B: `http-kms` (External KMS REST Endpoint, e.g., Vault Transit / Cloud KMS Proxy)
Keeps raw signing keys outside Node.js process memory:
- `TRIAD_KMS_PROVIDER=http-kms`
- `TRIAD_KMS_ENDPOINT`: KMS base URL (`https://` strictly enforced outside localhost when `NODE_ENV=production`).
- `TRIAD_KMS_AUTH_TOKEN`: Bearer credential for the KMS endpoint.
- `TRIAD_KMS_KEY_ID_SESSION` & `TRIAD_KMS_KEY_ID_LICENSE` (plus optional `TRIAD_KMS_KEY_ID_AUDIT`).
- Optional mTLS: `TRIAD_KMS_CLIENT_CERT`, `TRIAD_KMS_CLIENT_KEY`, `TRIAD_KMS_CA_CERT` (`rejectUnauthorized: true`).
- `HttpKmsProvider.init()` probes `GET /health` (3,000 ms timeout) and fails closed if unreachable.

#### Mode C: `pkcs11-hsm` (Hardware Security Module / SoftHSM Bridge)
Recommended for ASD-evaluated HSM custody under SECRET/TOP SECRET:
- `TRIAD_KMS_PROVIDER=pkcs11-hsm`
- `TRIAD_HSM_MODULE`: Path to PKCS#11 shared library (e.g., `/usr/lib/softhsm/libsofthsm2.so`).
- `TRIAD_HSM_SLOT`: HSM slot identifier.
- `TRIAD_HSM_KEY_LABEL`: Base key label in slot.
- `TRIAD_HSM_PIN` or `TRIAD_HSM_PIN_FILE`: Slot PIN (read from file if `TRIAD_HSM_PIN_FILE` is set).
- `TRIAD_HSM_BRIDGE_BIN`: Path to native PKCS#11 CLI bridge supporting `health` and `hmac-sign`.

### 2.2 Additional Fail-Closed Runtime Rules
- **Port validation (`parseServerPort` in `server.ts`):** `PORT` defaults to `3000` if unset; non-integers or values outside `1..65535` terminate startup.
- **Redis (`server/redisLocks.ts`):** If `REDIS_URL` is missing, malformed, or unreachable, lock acquisition/renew/release/status endpoints fail closed with **HTTP `503`** (`REDIS_UNAVAILABLE`) and MCP `-32005`.
- **Rust Core (`server/engineBridge.ts`):** If `triad-core-mcp` is missing or exceeds the 2,000 ms RPC timeout / restart budget (5 restarts / 60 s), telemetry and SEKED endpoints fail closed with **HTTP `503`** (`CORE_UNAVAILABLE`) and MCP `-32005`.
- **Go Daemon (`triadd/cmd/triadd/main.go`):** Validates `--kms-mode` (`env-kms`), `TRIAD_SESSION_HMAC_KEY`, SQLite WAL `VerifyHealth`, Redis `PING`, and `triad-core-mcp` `Health` synchronously on startup, exiting via `log.Fatalf` if any dependency fails.
- **Trusted Proxies & CORS (`server/auth.ts`):** `TRIAD_TRUSTED_PROXIES` is empty by default (trusts **no** `X-Forwarded-*` headers). Set comma-separated proxy IPs/CIDRs only when deployed behind a controlled TLS-terminating reverse proxy / IdP gateway, and set `TRIAD_ALLOWED_ORIGINS` for production browser origins.

### 2.3 Example `.env` Setup
Copy `.env.example` to `.env` and populate secrets:
```bash
cp .env.example .env
# Generate 256-bit keys (example using Node.js CSPRNG):
node -e "console.log('TRIAD_SESSION_HMAC_KEY=' + require('crypto').randomBytes(32).toString('hex'))"
node -e "console.log('TRIAD_LICENSE_VERIFY_KEY=' + require('crypto').randomBytes(32).toString('hex'))"
node -e "console.log('TRIAD_AUDIT_HMAC_KEY=' + require('crypto').randomBytes(32).toString('hex'))"
```

Start the Node gateway:
```bash
NODE_ENV=production node dist/server.cjs
# Or in development:
npm run dev
```

---

## 3. Step-by-Step Onboarding Lifecycle

The complete onboarding sequence can be executed via HTTP REST, `npm run cli -- ...` (`cli/triad.ts`), the native Go `triad` binary (`bin/triad`), or the Web Console (`OperatorAuthModal` & `LicenseModal`).

### Step 1: Dependency & Readiness Preflight
Verify KMS, Redis `PING`, SQLite WAL schema v2 integrity, and `triad-core-mcp` IPC liveness:
```bash
npm run cli -- onboard preflight
# Equivalent HTTP:
curl -sS http://127.0.0.1:3000/api/onboard/preflight
```
- **Expected Response:** HTTP `200` with `ready: true`, `kms.ready: true`, `redis.ready: true`, `sqlite.schemaVersion: 2`, `sqlite.integrityCheck: "ok"`, `coreEngine.ready: true`.
- If any dependency is down, returns HTTP `503` with exact diagnostic `error` fields.

### Step 2: Atomic First-Run Operator Credential Claim
Unless `TRIAD_ADMIN_PASSCODE` is set in the environment (`envManagedAuth: true`), claim the initial operator credential (`>= 12` characters with letters + digit/symbol per ACSC `ISM-1559`, stored via salted `scrypt` `N=16384`):
```bash
npm run cli -- auth claim --auto --operator operator-admin
# Or supply an explicit passcode:
npm run cli -- auth claim --operator operator-admin --passcode "Veklom#Prod2026!"
```
- **HTTP Equivalent:** `POST /api/auth/setup` with `{ "operatorId": "operator-admin", "passcode": "..." }`.
- **Atomicity:** Protected by `claimMutex` (`server/auth.ts`) and `INSERT INTO operator_credentials ... ON CONFLICT(id) DO NOTHING` (`server/db.ts`). Concurrent or repeat claims return **HTTP `409 Conflict`**.
- Export the issued Bearer token (`8h` TTL) for CLI steps:
  ```bash
  export TRIAD_TOKEN="<issued-token>"
  ```

### Step 3: Operator Sign-In (Subsequent Sessions)
For new sessions after initial claim (or when `TRIAD_ADMIN_PASSCODE` is env-managed):
```bash
npm run cli -- auth login --operator operator-admin --passcode "<passcode>"
export TRIAD_TOKEN="<issued-token>"
```
- **HTTP Equivalent:** `POST /api/auth/login`.
- **Brute-Force Protection:** Enforces per-IP `SlidingWindowRateLimiter` (`8` req / 60 s) plus persisted SQLite per-operator exponential lockout in `auth_lockout` (`5` failed attempts -> 15 min base lockout, HTTP `429` with `Retry-After`) and `runDummyScryptCheck()` timing equalization.

### Step 4: Issue & Activate KMS-Signed Entitlement Token
Entitlements are **not** read from a hardcoded catalog; the server verifies a KMS-signed token (`<base64urlPayload>.<signature>`) using `TRIAD_LICENSE_VERIFY_KEY` (HMAC-SHA256 hex or Ed25519 signature) via `verifySignedLicenseToken()` (`server/auth.ts`) and persists it in SQLite `license_grants`.

**Payload Schema (`SignedLicenseClaims`):**
```json
{
  "jti": "ent-prod-2026-001",
  "tier": "enterprise",
  "label": "Enterprise Sovereign Node",
  "unlockedFaces": ["swarm", "fintech", "spatial", "audit", "ingest"],
  "maxNodes": 1000,
  "shardCount": 16,
  "mcpEnabled": true,
  "customAuditRules": true,
  "iss": "veklom-kms",
  "iat": 1796443200000,
  "exp": 1827979200000
}
```
*(In controlled environments using `env-kms` HMAC verification, `issueSignedLicenseToken()` in `server/auth.ts` defines the canonical signing format; in `http-kms`/`pkcs11-hsm` or Ed25519 deployments, tokens are minted offline by the vendor/authority HSM private key.)*

**Activate via CLI or HTTP:**
```bash
npm run cli -- onboard activate --license-token "<signedToken>" --token "$TRIAD_TOKEN"
# Or HTTP:
curl -sS -X POST http://127.0.0.1:3000/api/license/validate \
  -H "Authorization: Bearer $TRIAD_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"signedToken":"<signedToken>"}'
```
- **Auth Guardrail:** Once operator auth is configured (`isAuthConfigured() === true`), `POST /api/license/validate` strictly requires `requireOperatorAuth` (`401` otherwise) to prevent unauthenticated tier-downgrade DoS. Unauthenticated activation is permitted only during initial unconfigured onboarding.

### Step 5: Verify ACSC ISM Dec 2026 Compliance Posture
```bash
npm run cli -- get compliance --profile ISM_SECRET
npm run cli -- get compliance --profile ISM_TOP_SECRET
```
- **HTTP Equivalent:** `GET /api/compliance/status?profile=ISM_SECRET|ISM_TOP_SECRET`.
- Confirms parsed OSCAL `2026.09.4` SECRET (`1,141` controls) and TOP SECRET (`1,150` controls) SHA-256 checksums, profile deltas (`19` SECRET-only / `28` TOP SECRET-only), the `2026-12` delta controls, and live subsystem readiness (`kmsReady`, `fipsOrHsmBacked`, `redisReady`, `coreReady`, `auditChainValid`).

### Step 6: Verify Full Audit Ledger Hash Chain & DB Integrity
```bash
npm run cli -- audit verify-chain
npm run cli -- get db-health
```
- **HTTP Equivalents:** `GET /api/audit/verify-chain` (`verifyAuditChainDetailed()` streaming SQLite `audit_ledger` in 500-row chunks from `AUDIT_GENESIS_HASH`) and `GET /api/db/verify` (`PRAGMA integrity_check(10)` + `PRAGMA foreign_key_check`).

### Step 7: Operational Verification & Session Revocation
Run a live telemetry step, Redis sharded lock round-trip, 3-Persona audit, and clean logout:
```bash
npm run cli -- telemetry step --node node-01 --x 1.25 --y 0.75 --z -0.40 --age-ms 12
npm run cli -- locks acquire --resource inventory_sku_993 --strategy SHARDED_TRIAD --shards 4 --ttl 12000
npm run cli -- audit run --resource lock:inventory_sku_993:b2 --profile ISM_SECRET
npm run cli -- auth logout --token "$TRIAD_TOKEN"
```
`POST /api/auth/logout` persists the token `jti` in SQLite `revoked_tokens` so the token is immediately rejected across subsequent requests and server restarts.
