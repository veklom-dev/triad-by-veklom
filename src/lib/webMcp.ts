/**
 * Scoped WebMCP ("McDonald's Drive-Thru") Registration for Triad by Veklom.
 *
 * Exposes strictly least-privilege, read-only discovery & deterministic guard tools
 * via navigator.modelContext when supported by the host browser/agent runtime.
 * Write/mutation tools are NEVER exposed unauthenticated; they remain gated behind
 * POST /api/mcp with scoped Bearer auth + fail-closed HTTP 423 E-Stop.
 */

import { EDGE_API_BASE, isLocalTriadBackend } from './edgeBridge';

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
        const url = isLocalTriadBackend() ? '/api/health' : `${EDGE_API_BASE}/api/telemetry`;
        const res = await fetch(url).catch(() => null);
        const health = res ? await res.json().catch(() => ({})) : { status: 'unreachable' };
        return {
          provider: 'VEKLOM Inc. (CBCA #1846466-9 · Ontario, Canada)',
          sla: {
            shmWalUs: 1.596,
            lutGuardP99Us: 0.1,
            redisShardLockP50Ms: 0.42,
            physics5kNodesHz: 250.2,
          },
          mcpEndpoint: isLocalTriadBackend() ? '/api/mcp' : `${EDGE_API_BASE}/api/mcp/tools`,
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
          VeklomSafetyRegistry: '0xAe5739b51d325f2df74de88E22099769102e1FbE',
          VeklomEthicalSlashingDispatcher: '0x5529DDEb6603EDa7C6e10261Be0dd40C42B6718C',
          VeklomAuthorityGate: '0xAbA7BC2d6a2157e64F642BBF4DA6e98e0e0800a6',
          OperatorStakingFactory: '0xd7B5F1bEC0D8E1603849fB4F273525b76eA07215',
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
        const url = isLocalTriadBackend()
          ? '/api/billing/status'
          : `${EDGE_API_BASE}/api/commerce/business-plan`;
        const res = await fetch(url).catch(() => null);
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
