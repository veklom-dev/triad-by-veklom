# Security Summary

**Reviewed Files**: 9 (`server.ts`, `src/App.tsx`, `src/components/WorkstationDrawer.tsx`, `src/components/AuditConsensusFlowD3.tsx`, `src/components/LicenseModal.tsx`, `src/components/OperatorAuthModal.tsx`, `src/types/triad.ts`, `index.html`, `.env.example`)
**Issues Resolved**: 6

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Unauthenticated Destructive & MCP Routes | `server.ts` | 1152 | Anyone could flush telemetry (`DELETE /api/logs`), force-evict active locks (`DELETE /api/logs/lock/:key`), or run mutating MCP tools without operator sign-in. | High | Fixed | Added `scrypt`-salted operator passcode claim/login with HMAC-SHA256 Bearer tokens (`requireOperatorAuth`) and lock-owner verification before evicting leases or mutating state via MCP. |
| Self-Service Tier Promotion Without Key | `server.ts` | 665 | `POST /api/license/validate` allowed switching to `enterprise` via a plain `tier` field without verifying a license key or operator session. | High | Fixed | Removed tier-only shortcuts; license validation now compares exact keys in constant time and requires operator authentication before activating Enterprise custom rule overrides. |
| Quarantine Bypass on Quarantined Resources | `server.ts` | 817 | `POST /api/locks/acquire` and MCP `triad_acquire_lock` still granted locks even after a 3-Persona Audit marked a resource `QUARANTINED` or `REJECTED`. | High | Fixed | Added server-side `quarantinedResources` enforcement returning HTTP 423 / MCP error until an authenticated operator clears the gate via `POST /api/audit/:id/authorize`. |
| Unchained Audit Records & Flush Exposure | `server.ts` | 917 | Audit records lacked a cryptographic link to prior records, and `DELETE /api/logs` cleared transient state without explicit chain integrity checks. | Medium | Fixed | Chained each `AuditRecord` (`prevAuditSha256` -> `groundTruthSha256`) from a fixed genesis hash, added `verifyAuditChain()`, and preserved the audit chain across telemetry flushes. |
| Missing Rate Limiting & SSE Stream Cap | `server.ts` | 396 | Authentication and API endpoints had no sliding-window rate limits, and `/api/stream` accepted unlimited concurrent SSE connections. | Medium | Fixed | Added IP rate limiters (`8/min` on `/api/auth/*`, `180/min` on `/api/*`) and capped concurrent SSE clients at `50`. |
| Missing Content-Security-Policy & HSTS | `server.ts` | 369 | HTTP responses lacked a `Content-Security-Policy` header and HTTPS `Strict-Transport-Security` header. | Medium | Fixed | Added strict `Content-Security-Policy`, `Strict-Transport-Security` on HTTPS, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| Credential & Session Handling | `server.ts`, `src/components/OperatorAuthModal.tsx` | Passcodes are read from `process.env.TRIAD_ADMIN_PASSCODE` or claimed once on first run via salted `scrypt` hashing; signed Bearer tokens are held strictly in React memory (`authToken`) and never written to browser storage. |
| Origin & Request Boundaries | `server.ts` | State-mutating routes verify request `Origin` against the active host/localhost allowlist (no wildcard `*` CORS) and enforce a `256kb` JSON payload limit. |
| Input Validation & AI Boundaries | `server.ts`, `src/App.tsx` | Telemetry, lock keys, MCP arguments, and JSON imports strip control characters, clamp numeric bounds, and block prompt/script/operator injection patterns (`detectInjectionPayload`). |
| Safe Rendering | `src/components/AuditConsensusFlowD3.tsx`, `src/components/WorkstationDrawer.tsx` | All UI and D3 SVG nodes render via React text bindings and `d3.select(...).text(...)` with zero raw HTML injection sinks. |
| Cryptography & Audit Integrity | `server.ts` | Replaced legacy non-cryptographic MD5 sharding with SHA-256 and chained every 3-Persona audit proof and human authorization signature using SHA-256. |

## PoC Verification

### 1. Unauthenticated Flush & Force Lock Eviction
#### Summary
| Field | Value |
|---|---|
| Issue Type | Missing Server-Side Authorization on Destructive Endpoints |
| Impact | High |
| Affected File | `server.ts:1224` |
| Test Scenario | `curl -X DELETE http://localhost:3000/api/logs` without an `Authorization: Bearer` token |

#### How It Was Fixed
Added `requireOperatorAuth` to `DELETE /api/logs` and `DELETE /api/logs/lock/:key` (which also accepts an exact `X-Lock-Owner` match for the lease holder) so unauthenticated requests are rejected before modifying state.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `DELETE /api/logs` enters handler at `server.ts:1252` | Calls `requireOperatorAuth(req, res)` |
| 2 | `extractBearerToken(req)` finds no valid `Bearer` header (`server.ts:103`) | `verifyOperatorToken` returns `null` |
| 3 | `requireOperatorAuth` returns HTTP `401` JSON (`authRequired: true`) | **Blocked Safely** |

#### Conclusion
**Fix Verified** - Unauthenticated callers can no longer flush telemetry or evict another client's active lock.

---

### 2. Unauthenticated Enterprise License Escalation
#### Summary
| Field | Value |
|---|---|
| Issue Type | Missing Key & Auth Verification on Tier Escalation |
| Impact | High |
| Affected File | `server.ts:681` |
| Test Scenario | `POST /api/license/validate` with `{"tier":"enterprise"}` and no `licenseKey` |

#### How It Was Fixed
Removed the unverified `tier` bypass in `POST /api/license/validate`, requiring constant-time key verification against `LICENSE_CATALOG` and operator sign-in when activating `VEKLOM-ENTERPRISE-ROOT` if operator credentials are configured.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Request reaches `POST /api/license/validate` (`server.ts:681`) | Reads `req.body?.licenseKey` |
| 2 | `rawKey` is empty because only `tier` was provided | Fails key presence check at `server.ts:683` |
| 3 | Returns HTTP `400` (`A valid Veklom license key is required.`) | **Blocked Safely** |

#### Conclusion
**Fix Verified** - Enterprise entitlements and custom guardrail overrides cannot be activated without a valid key and operator authorization.

---

### 3. Acquiring Locks on a Quarantined Resource
#### Summary
| Field | Value |
|---|---|
| Issue Type | Missing Enforcement After Security Quarantine |
| Impact | High |
| Affected File | `server.ts:822` |
| Test Scenario | Trigger injection audit on `inventory_sku_993`, then `POST /api/locks/acquire` with `{"resourceId":"inventory_sku_993"}` |

#### How It Was Fixed
Added `quarantinedResources` tracking inside `runThreePersonaAudit` and enforced an immediate HTTP `423` / MCP `-32004` block in `POST /api/locks/acquire` and `triad_acquire_lock` until a signed operator clears the resource via `POST /api/audit/:id/authorize`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `runThreePersonaAudit` detects injection/anomaly and adds `inventory_sku_993` to `quarantinedResources` | Resource marked quarantined |
| 2 | Subsequent `POST /api/locks/acquire` normalizes `resourceId` (`server.ts:818`) | Checks `quarantinedResources.has(resourceId)` |
| 3 | Returns HTTP `423` (`quarantined: true`) before creating any `ActiveLock` | **Blocked Safely** |

#### Conclusion
**Fix Verified** - Quarantined resources cannot acquire new locks or execute via MCP tools until cleared through the signed Human Authorization Gate.
