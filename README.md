<div align="center">
<img src="./assets/veklom-logo.svg" alt="VEKLOM" width="240" />

# Triad by Veklom

### One engine. Three critical infrastructure problems. Verifiable execution.

**A VEKLOM Technology Product**

[Live Demo](https://triad.veklom.com/landing) |
[Website](https://veklom.com/) |
[Onboarding](./docs/ONBOARDING.md) |
[Security & Audit](./docs/QUARANTINE_AND_SECURITY_AUDIT.md) |
[Licensing](./LICENSE) |
[Manifest](./veklom.yaml)
</div>

---

# 01. Corporate & Product Identity

| Field | Value |
|---|---|
| Legal Entity | Veklom Inc. |
| Jurisdiction | Canada (Ontario) |
| Corporate Statute | Canada Business Corporations Act (CBCA) |
| Product | Triad by Veklom |
| Product ID | `VKLM-TRIAD-001` |
| Division | Sovereign Runtime & Concurrency |
| Repository Type | Source & Distribution |
| Product Version | `2.0.0` |
| Documentation Version | `VGS-004 / 1.0.0-draft` |
| Development Status | `IMPLEMENTED` |
| Verification Status | `DEVELOPER_VERIFIED` (Independent audit `PENDING`) |
| Ownership Status | `PENDING_COUNSEL_REVIEW` |
| License | See [LICENSE](./LICENSE) |
| Maintainer | `anthony@veklom.com` |
| Last Reviewed | `2026-12-28` |

Corporate identity verification:
- Legal name: **Veklom Inc.**
- Incorporation number: **CBCA #1846466-9** (CRA BN: `731336178 RC0001`)
- Corporate record reference: [Corporations Canada Federal Search (#18464669)](http://ised-isde.canada.ca/cc/lgcy/fdrlCrpDtls.html?corpId=18464669&locale=en_CA)
- Verification date: `2026-12-28`

*Corporate identity does not establish ownership of every asset contained in this repository.*

---

# 02. Executive Overview

## What is Triad by Veklom?
Triad by Veklom is a compiled Rust + Go sovereign execution engine that solves three high-cost infrastructure failures inside one unified pipeline: (1) redundant 60 Hz spatial/sensor telemetry broadcasts, (2) transactional lock bottlenecks under burst load, and (3) unchecked autonomous AI agent writes. Triad combines a deterministic Kelvin-Voigt physics twin and Sparse-Dirty BLAKE3 Merkle DAG (`triad-core`), a 64-byte cache-line-padded local SHM-WAL ring, sharded atomic Redis `SET NX PX` locks, a 48-byte constant-time bitwise LUT guard, and an authenticated MCP JSON-RPC 2.0 server with fail-closed `HTTP 423` E-Stop enforcement. It is implemented, developer-verified on bare metal, and currently in **Pilot** availability.

## Who is it for?
- **Fintech & E-Commerce Engineering Teams** eliminating Redis Lua lock stalls during burst traffic.
- **Robotics, Drone & Spatial Compute Teams** cutting redundant telemetry bandwidth and cryptographic hashing.
- **Enterprise AI & Security Teams** placing deterministic, fail-closed guardrails in front of autonomous agents.

## Who is it not for?
- Teams expecting a zero-config hosted multi-tenant SaaS (Triad is local-first / self-hosted).
- Classified production environments without an external HSM/PKCS#11 provider and executed MSA.

---

# 03. Problem, Solution & Differentiation

| Capability | VEKLOM Approach | Evidence |
|---|---|---|
| Spatial Telemetry Compression | 0.8 mm Kelvin-Voigt deadband + Sparse-Dirty BLAKE3 Merkle (`3.997 ms` / `250.2 Hz` @ 5,000 nodes; `88.29%` hashes skipped) | [`triad-core/tests/perf_in_process.rs`](./triad-core/tests/perf_in_process.rs) |
| Local Hot-Path + Crash Durability | 64B cache-line-padded SHM-WAL ring (`1.596 µs/op`, `626k ops/s`, `0` events lost on crash, `1,000:1` Merkle batching) | [`triad-core/tests/shm_wal_falsification.rs`](./triad-core/tests/shm_wal_falsification.rs) |
| Distributed Lock Concurrency | Sharded atomic `SET NX PX` (`0.42 ms p50`, `0` double-acquires in 20-way race, fail-closed `HTTP 503`) | [`scripts/chaos-and-stress-harness.ts`](./scripts/chaos-and-stress-harness.ts) |
| Fail-Closed AI & On-Chain Proof | 48B constant-time LUT (`0.100 µs p99`, `500/500` blocked) + `HTTP 423` E-Stop + Base Sepolia `TriadMerkleAnchor` | [`0xf055b321…ff15`](https://sepolia.basescan.org/tx/0xf055b321a56e47828e5c4277a57069daa5d549c390727cf4ed68a0eace15ff15) |

*No competitive superiority is implied without documented comparative testing.*

---

# 04. Capabilities & Maturity

| ID | Capability | Status | Evidence |
|---|---|---|---|
| `VKLM-CAP-001` | 5,000-node Rust Physics Twin & Sparse BLAKE3 Merkle DAG | `VERIFIED` | [`perf_in_process.rs`](./triad-core/tests/perf_in_process.rs) |
| `VKLM-CAP-002` | 64B SHM-WAL Ring + 48B Constant-Time LUT Guard | `VERIFIED` | [`shm_wal_falsification.rs`](./triad-core/tests/shm_wal_falsification.rs) |
| `VKLM-CAP-003` | Base Sepolia `TriadMerkleAnchor` (`0x3B8440107BAD4901a5F23cE4fA8e1D138Fd5B09F`) | `VERIFIED` | [BaseScan](https://sepolia.basescan.org/address/0x3B8440107BAD4901a5F23cE4fA8e1D138Fd5B09F) |
| `VKLM-CAP-004` | Windows Native (`windows-native/`) & Google Cloud Run (`gcloud-native/`) | `IMPLEMENTED` | [Windows](./windows-native/README.md) · [GCloud](./gcloud-native/README.md) |
| `VKLM-CAP-005` | Stripe Checkout + Signed Webhook → KMS `TRD1.*` License Issuer | `IMPLEMENTED` | [`billing.go`](./triadd/internal/mcp/billing.go) |

*A `VERIFIED` designation reflects documented reproducible evidence within the stated test scope and does not constitute independent certification.*

---

# 05. System Architecture & Trust Boundaries

- **Public Read Surface:** `GET /landing`, `GET /api/health`, `GET /.well-known/agent.json`, `GET /llms.txt`, WebMCP read-only tools.
- **Authenticated Write Surface:** `POST /api/mcp`, `POST /api/locks/*`, `POST /api/telemetry/step`, `POST /api/audit`, `POST /api/shm/guard` (scoped Bearer auth + sliding-window rate limiter + fail-closed `HTTP 423` quarantine/E-Stop).
- **Restricted Surface:** `POST /api/billing/webhook` (`Stripe-Signature` HMAC-SHA256), `POST /api/audit/:id/authorize` (`ISM_TOP_SECRET` dual-control).
- **Port Allocation:** Locked to port **`7000`** (`127.0.0.1:7000`).

---

# 06. Product Boundaries & Limitations

| ID | Limitation | Impact | Mitigation |
|---|---|---|---|
| `VKLM-LIM-001` | Unsigned Windows `.exe` binaries under `Downloads/` trigger Smart App Control | External Windows users need signed binaries | Sign via `scripts/package-release.ps1 -RequireSign` or deploy on Linux/Docker |
| `VKLM-LIM-002` | On-chain contracts are deployed on Base Sepolia testnet (`84532`) | Not for live mainnet financial settlement | Mainnet deployment gated on multisig + executed MSA |

---

# 07. System Requirements

| Requirement | Specification |
|---|---|
| Operating System | Linux (Ubuntu 24.04 / Debian) or Windows 11 x64 |
| Runtime | Rust `1.78+`, Go `1.22+`, Node.js `22+ LTS`, Redis `>= 6.2` |
| Storage | Local SQLite WAL (default) or PostgreSQL 16 HA (`TRIAD_DB_URL`) |

---

# 08. Installation & Downloads

```bash
# Enterprise Linux / Docker HA Stack (triadd + Rust core + Redis + Postgres 16 + Caddy TLS)
docker compose -f deploy/docker-compose.enterprise.yml up -d

# Verify live health on locked port 7000
curl -s http://127.0.0.1:7000/api/health
```

Windows Native: see [`windows-native/README.md`](./windows-native/README.md). Google Cloud Run (Montréal): see [`gcloud-native/README.md`](./gcloud-native/README.md).

---

# 09. Reproducibility & Evidence

```bash
# 1. Rust bare-metal 5,000-node physics & SHM-WAL falsification benchmarks
cd triad-core && cargo test --release --test perf_in_process -- --nocapture
cargo test --release --test shm_wal_falsification -- --nocapture

# 2. Go daemon & guard tests
cd ../triadd && go test -count=1 ./...

# 3. Node unit, security & ACSC ISM compliance suites
cd .. && npm test
```

Independent third-party verification status: **PENDING**.

---

# 10. Security & Privacy

- **Security & Quarantine Audit:** [`docs/QUARANTINE_AND_SECURITY_AUDIT.md`](./docs/QUARANTINE_AND_SECURITY_AUDIT.md)
- **ACSC ISM 2026-12 Compliance Matrix:** [`docs/ISM_2026_12_COMPLIANCE_MATRIX.md`](./docs/ISM_2026_12_COMPLIANCE_MATRIX.md)
- **Vulnerability Disclosure:** `security@veklom.com` (private coordinated disclosure).
- **Privacy (PIPEDA / Québec Law 25):** Local-first architecture; references to regulatory frameworks are design considerations and do not constitute formal certification.

---

# 11. Intellectual Property & Licensing

Veklom Inc. identifies this repository as part of its technology portfolio. No patent protection or patent grant is implied unless explicitly documented. Repository usage is governed strictly by [LICENSE](./LICENSE). Commercial licensing: `anthony@veklom.com` · Legal: `legal@veklom.com`.

---

# 14. Machine & AI Discovery

- **Manifest:** [`veklom.yaml`](./veklom.yaml)
- **Agent Discovery:** `https://triad.veklom.com/.well-known/agent.json` · `https://triad.veklom.com/llms.txt`
- **Discovery Boundary:** Public discovery metadata never grants execution authority, private source access, or permission to bypass authentication.

---

# 17. Roadmap

- **Released:** `v2.0.0` Rust core, Go `triadd`, 64B SHM-WAL, 48B LUT guard, Stripe → KMS billing, Base Sepolia `TriadMerkleAnchor`, Windows & GCloud native packages.
- **In Progress:** Authenticode release signing, independent security audit.
- **Planned:** Base Mainnet multisig deployment, managed Canadian bare-metal cluster.

---

# 19. Federal Incorporation Disclaimer & Legal Notices

Veklom Inc. is incorporated under the Canada Business Corporations Act (`CBCA #1846466-9`, Ontario). Federal incorporation does not constitute Government of Canada endorsement, regulatory certification, patent protection, trademark registration, automatic intellectual property transfer, or a guarantee of technical or commercial performance.

Copyright © 2026 Veklom Inc. All rights reserved except as expressly permitted by [LICENSE](./LICENSE).

---

<div align="center">
<strong>VEKLOM</strong><br/>
Where Cloud Meets Its Private Side.<br/>
Canadian Technology · Governed Execution · Sovereign Infrastructure<br/>
<a href="https://veklom.com">https://veklom.com</a> · Standard: VGS-004 (1.0.0-draft) · Last Reviewed: 2026-12-28
</div>
