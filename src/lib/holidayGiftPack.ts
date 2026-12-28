/**
 * Triad by Veklom — Christmas Day Community Pledge & Sovereign Starter Gift Pack
 *
 * Zero-strings-attached holiday appreciation for every user (Free and Paid alike):
 * - Plain-spoken VEKLOM Community Pledge
 * - 3 Pre-Verified Triad Sovereign Starter Packs (real TypeScript / Python / YAML code to keep forever)
 */

export interface HolidayGiftArtifact {
  id: string;
  title: string;
  subtitle: string;
  fileName: string;
  mimeType: string;
  badge: string;
  content: string;
}

export const VEKLOM_COMMUNITY_PLEDGE = {
  headline: 'Thank you for trusting VEKLOM.',
  greeting:
    'We value your support and thank you for trusting us. Whether you are on the free tier or a paid plan, here is something real on us to show our appreciation — thank you for being part of this community.',
  commitments: [
    {
      title: 'Your trust is sacred',
      body: 'Zero ad trackers, zero selling your data, and ASD/ACSC ISM-grade security for everyone — never locked behind an enterprise paywall.',
    },
    {
      title: 'A level playing field',
      body: 'Solo builders, students, and independent teams get real Kelvin-Voigt telemetry, sub-millisecond sharded Redis locks, BLAKE3 Merkle DAGs, and SEKED governance — not crippled toys.',
    },
    {
      title: 'Proof over hype',
      body: 'We will always show the real math, real tests, and real code — and be honest about what software can and cannot certify.',
    },
    {
      title: 'Built for the long haul',
      body: 'No dark patterns, no auto-renew traps, and no shortcuts. Treat people how you want to be treated.',
    },
  ],
};

export const HOLIDAY_TRIAD_GIFTS: HolidayGiftArtifact[] = [
  {
    id: 'triad-seked-preflight',
    title: 'SEKED Preflight & Sharded Lock Starter',
    subtitle: 'Drop-in TypeScript SDK pattern for blocking SEKED governance + Redis SET NX PX leases',
    fileName: 'triad-seked-preflight.ts',
    mimeType: 'text/typescript; charset=utf-8',
    badge: 'TypeScript · SDK',
    content: `// VEKLOM Triad Holiday Community Gift (Keep Forever)
// Deterministic SEKED Governance Preflight + Sub-Millisecond Sharded Redis Lock Pattern

import { TriadClient } from '@veklom/triad-sdk';

async function runGuardedMutation() {
  const client = new TriadClient({ baseUrl: process.env.TRIAD_BASE_URL ?? 'http://127.0.0.1:4000' });
  await client.authLogin(
    process.env.TRIAD_OPERATOR_ID ?? 'operator-1',
    process.env.TRIAD_OPERATOR_PASSCODE ?? ''
  );

  // 1. Non-blocking SEKED 1-of-9 preflight
  const evalRes = await client.sekedEvaluate({ e: 6, r: 1, c: 8, d: 6, s: 8, face: 'fintech' });
  if (evalRes.directive === 'HALT' || evalRes.directive === 'WAIT') {
    throw new Error(\`Actuation halted by SEKED directive: \${String(evalRes.directive)}\`);
  }

  // 2. Blocking sharded Redis SET NX PX lease
  const lease = await client.acquireLock({ resourceId: 'vault_shard_01', ttlMs: 3000 });
  try {
    console.log('Lease acquired:', lease.key, 'latencyMs:', lease.latencyMs);
  } finally {
    if (typeof lease.key === 'string' && typeof lease.ownerToken === 'string') {
      await client.releaseLock(lease.key, lease.ownerToken);
    }
  }
}

runGuardedMutation().catch((err) => {
  console.error(err);
  process.exit(1);
});
`,
  },
  {
    id: 'triad-robotics-mcp-loop',
    title: 'Embodied Robotics Telemetry & MCP Agent Loop',
    subtitle: 'Zero-dependency Python 3.10+ loop stepping Kelvin-Voigt 0.8mm nodes & verifying BLAKE3 DAG',
    fileName: 'triad-robotics-mcp-loop.py',
    mimeType: 'text/x-python; charset=utf-8',
    badge: 'Python · MCP',
    content: `# VEKLOM Triad Holiday Community Gift (Keep Forever)
# Autonomous Robotics Pre-Flight & Kelvin-Voigt 0.8mm Deadband Telemetry Loop

import os
from triad_sdk import TriadClient

def main() -> None:
    client = TriadClient(os.environ.get("TRIAD_BASE_URL", "http://127.0.0.1:4000"))
    client.auth_login(
        os.environ.get("TRIAD_OPERATOR_ID", "operator-1"),
        os.environ["TRIAD_OPERATOR_PASSCODE"],
    )

    step = client.telemetry_step(
        dt=0.016,
        nodes=[
            {"nodeId": "uav-01", "pReal": [1.20, 0.50, -0.80]},
            {"nodeId": "uav-02", "pReal": [-1.00, 0.80, 0.60]},
        ],
    )
    dag = client.mcp_call("triad_get_dag_root")
    chain = client.verify_audit_chain()
    print("DAG Root:", dag.get("result"), "Step:", step.get("dagRoot"), "Chain valid:", chain.get("valid"))

if __name__ == "__main__":
    main()
`,
  },
  {
    id: 'triad-ism-2026-hardening',
    title: 'ACSC ISM Dec 2026 Triad Hardening Baseline',
    subtitle: 'Portable SECRET / TOP SECRET security checklist covering HSM/KMS, TLS 1.3, and ISM-2169/2229',
    fileName: 'triad-ism-2026-hardening.yaml',
    mimeType: 'text/yaml; charset=utf-8',
    badge: 'YAML · ISM 2026',
    content: `# VEKLOM Triad Holiday Community Gift (Keep Forever)
# Portable ACSC ISM December 2026 Hardening Starter Baseline for Triad Deployments

baseline:
  edition: "ACSC ISM December 2026 (SECRET / TOP SECRET)"
  zero_tracker_egress_policy: "default-deny-allowlist"
  kms:
    required_modes_classified: ["http-kms", "pkcs11-hsm"]
    fail_closed_on_missing_key: true
  redis:
    scheme: "rediss://"
    eviction_policy: "noeviction"
  http_headers:
    content_security_policy: "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'"
    x_frame_options: "DENY"
    x_content_type_options: "nosniff"
    referrer_policy: "no-referrer"
    ai_training_opt_out: "strict; ism-2169"
  authentication:
    min_passcode_length_ism_1559: 12
    max_failed_attempts_before_lockout: 5
    lockout_window_minutes: 15
    dual_control_top_secret: true
  audit_integrity:
    hash_chain_algorithm: "SHA-256"
    merkle_dag_algorithm: "BLAKE3"
    secret_redaction_ism_2229: true
`,
  },
];
