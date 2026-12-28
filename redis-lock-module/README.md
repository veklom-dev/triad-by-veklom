# Redis Lua Atomic Distributed Lock Module (Triad Hardened)

[![Redis Version](https://img.shields.io/badge/redis-%3E%3D%206.2.0-red?style=flat-square)](#)
[![Compliance](https://img.shields.io/badge/ACSC%20ISM-Dec%202026-emerald?style=flat-square)](#)

A deterministic, fail-closed atomic distributed lock module utilizing **Redis `SET ... NX PX`** and server-side **Redis Lua Scripts** (`acquire.lua`, `renew.lua`, `release.lua`, `status.lua`) to eliminate concurrent double checkouts, payment collisions, inventory races, and split-brain leases.

---

## Security & Fail-Closed Design

1. **Zero In-Memory Fallback**: If `REDIS_URL` is unset or Redis fails `PING`, lock endpoints fail closed with **HTTP `503 Service Unavailable`** (`REDIS_UNAVAILABLE`) — never falling back to process-local memory.
2. **Deterministic Sharding**: Lock keys use `lock:<resourceId>:b<shardId>` with `shardId = FNV-1a(resourceId) % shardCount` (or `SHA-256` / validated explicit `shardId`), guaranteeing mutual exclusion across competing clients.
3. **CSPRNG Ownership Tokens**: Lock leases use `crypto.randomUUID()` (Node) / `secrets.token_hex(16)` (Python) ownership tokens verified atomically by `renew.lua` and `release.lua`.
4. **Hardened Persistence & Memory Policy**: `docker-compose.yml` enforces `--requirepass "$REDIS_PASSWORD"`, `--appendonly yes`, and `--maxmemory-policy noeviction`.
5. **Authenticated Endpoints & Telemetry**: State-changing routes and telemetry forwarding to `POST /api/logs` require `Authorization: Bearer <token>`.

---

## Module File Layout

```text
redis-lock-module/
├── scripts/
│   ├── acquire.lua         # Atomically acquires/re-enters lock registers
│   ├── renew.lua           # Dynamically extends active leases
│   ├── release.lua         # Ownership-verified lock release
│   └── status.lua          # Ownership and PTTL inspection
├── examples/
│   ├── node/
│   │   ├── package.json    # Express + ioredis v5 dependencies
│   │   ├── redisLock.js    # Fail-closed Node.js ioredis Lua wrapper
│   │   └── server.js       # Authenticated Express checkout example
│   └── python/
│       ├── requirements.txt# FastAPI + redis-py dependencies
│       ├── redis_lock.py   # Fail-closed Python redis-py Lua wrapper
│       └── main.py         # Authenticated FastAPI reservation example
├── docker-compose.yml      # Password-protected Redis with noeviction + AOF
├── marketplace.json        # Package metadata
└── README.md               # Module guide
```

---

## Hardened Redis Setup

Set `REDIS_PASSWORD` before starting the container:

```bash
export REDIS_PASSWORD="replace-with-strong-32byte-secret"
cd redis-lock-module
docker compose up -d
```

Verify connectivity:

```bash
REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli ping
# Returns: PONG
```

---

## API Interface Specification

### 1. `acquireLock(key, owner, ttlMs)` / `acquire_lock(key, owner, ttl_ms)`
Atomically attempts to obtain an exclusive handle for `key` (`lock:<resourceId>:b<shardId>`).
* **Returns**: `true` on success; `false` on active contention. Throws `RedisUnavailableError` (HTTP `503`) if Redis is unreachable.

### 2. `renewLock(key, owner, ttlMs)` / `renew_lock(key, owner, ttl_ms)`
Extends the active lease via `renew.lua` (`GET == ARGV[1] -> PEXPIRE`) if and only if `owner` matches.

### 3. `releaseLock(key, owner)` / `release_lock(key, owner)`
Atomically deletes the lock via `release.lua` (`GET == ARGV[1] -> DEL`) if and only if `owner` matches.

### 4. `getLockStatus(key)` / `get_lock_status(key)`
Executes `status.lua` (`GET` + `PTTL`) returning `{ isLocked, owner, ttlRemainingMs }`.

---

## Node.js / Express Example

```bash
cd redis-lock-module/examples/node
npm install
export REDIS_URL="redis://:${REDIS_PASSWORD}@127.0.0.1:6379"
export EXAMPLE_AUTH_TOKEN="your-operator-bearer-token"
npm start
```

```javascript
import {
  RedisLockManager,
  deterministicShardKey,
  generateClientToken,
} from './redisLock.js';

const lockManager = new RedisLockManager(process.env.REDIS_URL);
const lockKey = deterministicShardKey('checkout_tx:user_1209', 4);
const clientToken = generateClientToken('worker');

const acquired = await lockManager.acquireLock(lockKey, clientToken, 10000);
if (!acquired) {
  throw new Error('Contention detected');
}
try {
  // Perform protected work
} finally {
  await lockManager.releaseLock(lockKey, clientToken);
}
```

---

## Python / FastAPI Example

```bash
cd redis-lock-module/examples/python
pip install -r requirements.txt
export REDIS_URL="redis://:${REDIS_PASSWORD}@127.0.0.1:6379"
export EXAMPLE_AUTH_TOKEN="your-operator-bearer-token"
python main.py
```

---

## Operational Failure Modes

* **Redis OOM / Eviction**: Configured with `--maxmemory-policy noeviction` so active locks are never silently dropped under memory pressure.
* **Redis Outage / Split**: Clients fail closed (`HTTP 503` / `REDIS_UNAVAILABLE`) rather than falling back to local memory.
* **Long GC / Network Pauses**: Renew active leases at `TTL / 3` via `renew.lua` with `expiresAt` tracking.
