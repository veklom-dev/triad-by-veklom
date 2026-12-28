/**
 * Scoped WebMCP ("McDonald's Drive-Thru") Registration for Triad by Veklom.
 *
 * Exposes strictly least-privilege, read-only discovery & deterministic guard tools
 * via navigator.modelContext when supported by the host browser/agent runtime.
 * Write/mutation tools are NEVER exposed unauthenticated; they remain gated behind
 * POST /api/mcp with scoped Bearer auth + fail-closed HTTP 423 E-Stop.
 */

interface WebMcpTool {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations?: {
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
    idempotentHint?: boolean;
    openWorldHint?: boolean;
  };
  execute: (args: Record<string, unknown>) => Promise<unknown>;
}

interface NavigatorWithModelContext extends Navigator {
  modelContext?: {
    registerTool?: (tool: WebMcpTool) => void;
    provideContext?: (ctx: { tools: WebMcpTool[] }) => void;
  };
}

let registered = false;

export function registerTriadWebMcp(): boolean {
  if (registered || typeof navigator === 'undefined') return false;
  const nav = navigator as NavigatorWithModelContext;
  const mc = nav.modelContext;
  if (!mc) return false;

  const tools: WebMcpTool[] = [
    {
      name: 'triad_get_sla_and_health',
      description:
        'In-and-out read-only probe: returns Triad daemon health, Redis/Rust readiness, and measured SLA bounds (0.10us guard, 0.42ms lock, 250Hz physics).',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      execute: async () => {
        const res = await fetch('/api/health').catch(() => null);
        const health = res ? await res.json().catch(() => ({})) : { status: 'unreachable' };
        return {
          provider: 'VEKLOM Inc. (CBCA #1846466-9, Ontario)',
          sla: {
            shmWalUs: 1.596,
            lutGuardP99Us: 0.1,
            redisShardLockP50Ms: 0.42,
            physics5kNodesHz: 250.2,
          },
          mcpEndpoint: '/api/mcp',
          authRequiredForWrites: true,
          health,
        };
      },
    },
    {
      name: 'triad_get_onchain_proof',
      description:
        'In-and-out read-only probe: returns the 5 live Base Sepolia (Chain ID 84532) VEKLOM & TriadMerkleAnchor contract addresses.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      execute: async () => ({
        chainId: 84532,
        rpc: 'https://sepolia.base.org',
        contracts: {
          TriadMerkleAnchor: '0x3B8440107BAD4901a5F23cE4fA8e1D138Fd5B09F',
          VeklomSafetyRegistry: '0x303b164470010c49400139c2afa50bfc5a14c43a',
          VeklomEthicalSlashingDispatcher: '0x401f0545f6d897952e215c86302b9f34d935a75e',
          VeklomAuthorityGate: '0x42812a850685bc1ddcf1b8f552dd37b27aaf7a5b',
          OperatorStakingFactory: '0xae7a99bf4268aac693cc6305c73fb6f87e155a59',
        },
      }),
    },
    {
      name: 'triad_get_licensing_tiers',
      description:
        'In-and-out read-only probe: returns Triad self-hosted & enterprise licensing tiers and Stripe Checkout availability.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      execute: async () => {
        const res = await fetch('/api/billing/status').catch(() => null);
        return res && res.ok ? res.json() : { status: 'self_hosted_mode', contact: 'founder@veklom.com' };
      },
    },
  ];

  try {
    if (typeof mc.provideContext === 'function') {
      mc.provideContext({ tools });
      registered = true;
      return true;
    }
    if (typeof mc.registerTool === 'function') {
      for (const tool of tools) {
        mc.registerTool(tool);
      }
      registered = true;
      return true;
    }
  } catch {
    return false;
  }
  return false;
}
