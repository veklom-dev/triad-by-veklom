# Triad by Veklom — Triad Engine & SEKED Governance Platform

Production MDA client platform unifying:
- **5 Modular Console Faces**: Triad Robotics (`swarm`), Triad Concurrency (`fintech`), Triad Spatial (`spatial`), Triad Audit (`audit`), and Triad Ingest (`ingest`).
- **Compiled Rust Core (`triad-core`)**: Kelvin-Voigt visco-elastic twin (`0.8mm` deadband filter, `15.0mm` drift reset, `400ms` confidence-decay gate, `24-slot` priority-weighted dropper), BLAKE3 Sparse-Dirty Merkle DAG, SEKED 23-byte Int16 + CRC32C wire frames & 100k gate, and embedded MCP JSON-RPC 2.0 stdio server (`triad-core-mcp`).
- **Go Native Daemon & CLI (`triadd` / `triad`)**: High-concurrency Go plane sharing the exact Redis lock keyspace, SQLite WAL schema, KMS contract, and `triad-core-mcp` IPC bridge.
- **Real Sharded Atomic Redis Locks**: Deterministic FNV-1a sharded `SET lock:<res>:b<shard> <token> NX PX <ttl>`, companion `lockmeta:*` tracking, ownership-verified Lua `renew.lua` / `release.lua` / `status.lua`, and strict fail-closed `503` when Redis is unavailable.
- **ACSC ISM December 2026 Compliance**: Aligned with `https://www.cyber.gov.au/ism/2026-12` across OSCAL `2026.09.4` SECRET (1,141 controls) and TOP SECRET (1,150 controls) profiles (`compliance/oscal/`), including `ISM-2169`, `ISM-1559`, `ISM-1873/1874`, `ISM-1870/1871`, and `ISM-1807/2170/2205`.

---

## Prerequisites

- **Node.js** `>= 22.x` (`node:sqlite`, `node:test`, native `fetch`)
- **Rust toolchain** `>= 1.78` (`cargo`, `rustc`) for `triad-core`
- **Go toolchain** `>= 1.22` (`go`) for `triadd` & native `triad` binary
- **Redis** `>= 6.2.0` (`redis-server`, configured with `--maxmemory-policy noeviction --appendonly yes --requirepass`)

---

## Build Instructions

### 1. Install Node Dependencies & Build Web/Server Bundle
```bash
npm install
npm run lint
npm run build
```

### 2. Build Rust `triad-core` (`triad-core-mcp`)
```bash
cargo test --manifest-path triad-core/Cargo.toml
cargo build --release --manifest-path triad-core/Cargo.toml
```

### 3. Build Go `triadd` & `triad` Native Binaries
```bash
cd triadd
go test ./...
go build -o ../bin/triadd ./cmd/triadd
go build -o ../bin/triad ./cmd/triad
cd ..
```

---

## Fail-Closed Startup & Production Onboarding

Triad enforces strict **fail-closed** startup with zero hardcoded fallback secrets, zero static license catalogs, and zero simulated Redis/engine fallbacks:

1. **Provision Environment**: Copy `.env.example` to `.env` and configure:
   - `TRIAD_KMS_PROVIDER` (`env-kms`, `http-kms`, or `pkcs11-hsm`) and >=256-bit KMS keys/endpoints.
   - `REDIS_URL` pointing to a live Redis instance (use `rediss://` for SECRET/TOP SECRET).
   - `TRIAD_CORE_BIN` pointing to the compiled `triad-core-mcp` binary.
   - `TRIAD_TRUSTED_PROXIES` / `TRIAD_ALLOWED_ORIGINS` as required by your network boundary.
2. **Start Daemon**:
   ```bash
   npm run dev
   # or production bundle:
   NODE_ENV=production node dist/server.cjs
   ```
3. **Run Onboarding Preflight & Claim Operator**:
   ```bash
   npm run cli -- onboard preflight
   npm run cli -- auth claim --auto --operator operator-admin
   export TRIAD_TOKEN="<issued-bearer-token>"
   ```
4. **Activate KMS-Signed License Entitlement**:
   ```bash
   npm run cli -- onboard activate --token "<kms-signed-entitlement-token>"
   ```

---

## Unified CLI Usage (`cli/triad.ts`)

```bash
# Onboarding & Auth
npm run cli -- onboard preflight
npm run cli -- onboard activate --token <signedToken>
npm run cli -- auth status
npm run cli -- auth login --operator operator-admin --passcode <pw>
npm run cli -- auth logout

# Inspection (GET)
npm run cli -- get health
npm run cli -- get compliance --profile ISM_TOP_SECRET
npm run cli -- get db-health
npm run cli -- get discovery
npm run cli -- get spec
npm run cli -- get telemetry
npm run cli -- get locks
npm run cli -- get audits
npm run cli -- get seked --face swarm --profile triad_runtime
npm run cli -- get dag-root

# Sharded Redis Locks & Telemetry Step
npm run cli -- locks acquire --resource inventory_sku_993 --strategy SHARDED_TRIAD --shards 4 --ttl 12000
npm run cli -- locks renew --key lock:inventory_sku_993:b0 --owner <clientId> --ttl 12000
npm run cli -- locks status --key lock:inventory_sku_993:b0
npm run cli -- locks release --key lock:inventory_sku_993:b0 --owner <clientId>
npm run cli -- locks ingest --key lock:payment_charge:115:b1 --latency 0.12
npm run cli -- locks flush
npm run cli -- telemetry step --node node-01 --x 1.25 --y 0.75 --z -0.40 --age-ms 12

# 3-Persona Audit, Chain Verification & SEKED
npm run cli -- audit run --resource lock:inventory_sku_993:b2 --profile ISM_SECRET
npm run cli -- audit verify-chain
npm run cli -- audit authorize --id <auditId> --decision APPROVE_OVERRIDE --confirm-resource inventory_sku_993 --note "Verified maintenance window"
npm run cli -- seked eval --e 8 --r 1 --c 9 --d 7 --s 8
npm run cli -- seked verify-100k --profile triad_runtime

# MCP & SSE Stream
npm run cli -- mcp initialize
npm run cli -- mcp list
npm run cli -- mcp call triad_get_dag_root
npm run cli -- stream --limit 5
```

---

## Verification & Compliance Suites

- **Offline Deterministic Unit, Security & Compliance Tests**:
  ```bash
  npm test
  # Runs test:unit && test:security && test:compliance
  ```
- **Live Redis & Native Binary Integration Suite** (requires `REDIS_URL`, `TRIAD_KMS_*`, `triad-core-mcp`, `triadd`):
  ```bash
  npm run test:integration
  ```
- **Compliance Documentation**:
  - `docs/ISM_2026_12_COMPLIANCE_MATRIX.md`
  - `docs/QUARANTINE_AND_SECURITY_AUDIT.md`
  - `docs/ONBOARDING.md`
