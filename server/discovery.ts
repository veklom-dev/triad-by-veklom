import type express from 'express';
import {
  ISM_BASELINE_LABEL,
  LIFECYCLE_STAGES,
  TRIAD_OPERATION_CATALOG,
} from '../src/lib/triadApiCliSpec.js';
import { parseTrustedProxies, resolveTrustedHostAndProto } from './auth.js';

export interface DiscoveryEndpointEntry {
  path: string;
  contentType: string;
  purpose: string;
  audience: 'Crawler & Search' | 'AI / LLM Agent' | 'M2M & MCP' | 'Security Policy';
}

export const M2M_DISCOVERY_CATALOG: DiscoveryEndpointEntry[] = [
  {
    path: '/robots.txt',
    contentType: 'text/plain',
    purpose: 'Crawl boundaries keeping automated bots on read-only billboards and away from auth/mutation gates.',
    audience: 'Crawler & Search',
  },
  {
    path: '/sitemap.xml',
    contentType: 'application/xml',
    purpose: 'Canonical XML sitemap covering all 5 Triad faces plus machine discovery endpoints.',
    audience: 'Crawler & Search',
  },
  {
    path: '/llms.txt',
    contentType: 'text/markdown',
    purpose: 'High-speed AI Agent Context index ("highway billboard") for immediate capability triage.',
    audience: 'AI / LLM Agent',
  },
  {
    path: '/llms-full.txt',
    contentType: 'text/markdown',
    purpose: 'Complete zero-JS markdown specification covering APIs, CLI, MCP, SEKED, and Robotics guardrails.',
    audience: 'AI / LLM Agent',
  },
  {
    path: '/docs/triad-m2m.md',
    contentType: 'text/markdown',
    purpose: 'Structured markdown doc with AI Agent Context header and Gemini Robotics ER 2 trajectory safety pattern.',
    audience: 'AI / LLM Agent',
  },
  {
    path: '/.well-known/mcp.json',
    contentType: 'application/json',
    purpose: 'MCP JSON-RPC 2.0 discovery manifest declaring BLOCKING vs NON_BLOCKING tools and auth tiers.',
    audience: 'M2M & MCP',
  },
  {
    path: '/.well-known/agent.json',
    contentType: 'application/json',
    purpose: 'A2A-compatible Agent Card describing read-only discovery routes, capabilities, and ISM controls.',
    audience: 'M2M & MCP',
  },
  {
    path: '/.well-known/security.txt',
    contentType: 'text/plain',
    purpose: 'RFC 9116 security policy & machine-readable assurance notice.',
    audience: 'Security Policy',
  },
];

export function resolveSafeOrigin(
  req: express.Request,
  trustedProxies: string[] = parseTrustedProxies()
): string {
  const envOrigin = (process.env.APP_URL || '').trim();
  if (envOrigin) {
    try {
      const u = new URL(envOrigin);
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        return u.origin;
      }
    } catch {
      // ignore invalid env URL and fall back safely
    }
  }

  return resolveTrustedHostAndProto(req, trustedProxies).origin;
}

function enforceOneWayReadOnly(req: express.Request, res: express.Response): boolean {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.setHeader('Allow', 'GET, HEAD');
    res.status(405).json({
      error: 'Method not allowed. M2M discovery billboards are strictly read-only.',
    });
    return false;
  }
  res.setHeader('Cache-Control', 'public, max-age=300');
  res.setHeader('X-Robots-Tag', 'all');
  res.setHeader('X-Triad-Surface', 'one-way-billboard');
  return true;
}

function buildLlmsTxt(origin: string): string {
  return `# Triad by Veklom

> Deterministic spatial telemetry, sub-millisecond sharded Redis lock concurrency, Sparse-Dirty Merkle DAG verification, and the SEKED 1-of-9 governance kernel exposed over HTTP, SSE, CLI, and MCP JSON-RPC 2.0.

## AI Agent Context
- Full documentation & schemas: ${origin}/llms-full.txt
- M2M Integration & Robotics Guardrails (Markdown): ${origin}/docs/triad-m2m.md
- MCP Discovery Card: ${origin}/.well-known/mcp.json
- Agent Capability Card: ${origin}/.well-known/agent.json
- Live Open API & CLI Catalog (JSON): ${origin}/api/spec
- Live Sitemap (XML): ${origin}/sitemap.xml

## Core Product Faces (Human & Agent Views)
- [Triad Robotics](${origin}/?face=swarm): 100-node edge swarm telemetry, 0.8mm Kelvin-Voigt deadband filter, 24-slot priority ring buffer.
- [Triad Concurrency](${origin}/?face=fintech): Sub-millisecond sharded SET NX PX lock execution vs legacy EVALSHA contention.
- [Triad Spatial](${origin}/?face=spatial): 6-DOF Kelvin-Voigt digital twin, spatial octree indexing, and Sparse-Dirty Merkle DAG root.
- [Triad Audit](${origin}/?face=audit): 3-Persona debate consensus (Reflex vs Architect vs Anchor), SEKED 1-of-9 governance, chained SHA-256 ledger, ${ISM_BASELINE_LABEL} controls.
- [Triad Ingest](${origin}/?face=ingest): Edge pipeline router, SSE frame stream, and embedded triadd MCP JSON-RPC 2.0 server.

## Trust & Safety Boundary (Read-Only vs Authenticated Writes)
- Open read-only endpoints: \`GET /api/health\`, \`GET /api/onboard/preflight\`, \`GET /api/compliance/status\`, \`GET /api/spec\`, \`GET /api/logs\`, \`GET /api/locks/status/:key\`, \`GET /api/audit/verify-chain\`, \`GET /api/seked\`, \`GET /api/stream\`, and read MCP tools (\`triad_read_telemetry\`, \`triad_get_dag_root\`, \`triad_eval_seked\`).
- Protected state mutations (\`POST /api/audit\`, \`POST /api/logs\`, \`POST /api/locks/*\`, \`POST /api/telemetry/step\`, \`DELETE /api/logs*\`, \`POST /api/audit/:id/authorize\`, \`POST /api/auth/logout\`) require Operator Bearer auth (\`Authorization: Bearer <token>\`) and enforce human-in-the-loop authorization gates on quarantined resources.
`;
}

function buildLlmsFullTxt(origin: string): string {
  const stageSections = LIFECYCLE_STAGES.map((st) => {
    const ops = TRIAD_OPERATION_CATALOG.filter((o) => o.stage === st.id);
    const lines = ops.map(
      (op) =>
        `- **${op.title}** (\`${op.method} ${op.path}\` | CLI: \`${op.cliCommand}\` | Auth: ${
          op.requiresAuth ? 'Operator Bearer Required' : 'Public Read / Safe Eval'
        }): ${op.summary}`
    );
    return `### ${st.label}\n${st.description}\n${lines.join('\n')}`;
  }).join('\n\n');

  return `# Triad by Veklom — Full M2M & Agent Specification

> ## AI Agent Context
> - Compact Index: ${origin}/llms.txt
> - M2M Markdown Guide: ${origin}/docs/triad-m2m.md
> - Live JSON Spec: ${origin}/api/spec
> - MCP JSON-RPC 2.0 Endpoint: ${origin}/api/mcp

## 1. Architecture Summary
Triad unifies five modular operational faces over a single deterministic state engine:
1. **Kelvin-Voigt Predictive Twin & 0.8mm Deadband**: Suppresses redundant network transmissions until physical deviation exceeds 0.8mm (or drift resets at 15.0mm).
2. **Sharded Atomic Concurrency (SET NX PX)**: Replaces monolithic \`EVALSHA\` locking with sub-bucket hashed \`SET NX PX\` keys for sub-0.15ms lock evaluation.
3. **SEKED Universal Governance Kernel**: Maps 5 bounded primitives \`(E, R, C, D, S)\` in \`0..9\` into non-singular ratios \`σ = (E+D)/(R+1)\`, \`CI = C/(R+1)\`, \`SI = (E+D)>0 ? 2S/(E+D) : 2S\` and deterministically emits 1 of 9 directives (\`HALT\`, \`WAIT\`, \`STABILIZE\`, \`GRIND\`, \`CLARIFY\`, \`FORTIFY\`, \`EXECUTE\`, \`SCALE BACK\`, \`EXPAND\`) encoded in 23-byte Int16 frames with Castagnoli CRC32C checksums.
4. **${ISM_BASELINE_LABEL} Audit Chain**: Every audit record links to \`prevAuditSha256\` and locks quarantined resources until signed by an authenticated operator via \`POST /api/audit/:id/authorize\`.

## 2. Embodied Robotics & Trajectory Pre-Flight Contract
For embodied vision/action agents (such as Gemini Robotics ER 2 emitting normalized \`[y, x]\` waypoints in \`0..1000\` or 3D trajectories):
- Execute \`triad_eval_seked\` and \`triad_acquire_lock\` with \`BLOCKING\` semantics before dispatching physical actuator motion.
- \`triad_read_telemetry\` returns both metric 3D coordinates \`(x, y, z)\` and normalized \`0..1000\` \`[y, x]\` arena coordinates so embodied agents align perception with lock ownership cleanly.
- Abort or hold actuation immediately whenever \`directive === "HALT"\` or \`directive === "WAIT"\`, or when a target resource is quarantined (\`HTTP 423\`).

## 3. Complete HTTP API & Unified CLI Catalog
${stageSections}
`;
}

function buildM2mMarkdownDoc(origin: string): string {
  return `> ## AI Agent Context
> - Full documentation index: ${origin}/llms.txt
> - Complete machine spec: ${origin}/llms-full.txt
> - Live MCP discovery manifest: ${origin}/.well-known/mcp.json
> - Live Open API catalog: ${origin}/api/spec

# Triad by Veklom — Machine-to-Machine & Robotics Integration Guide

Triad provides a single read-only discovery plane ("one-way billboard") paired with authenticated transactional control over HTTP, SSE, CLI (\`npm run cli -- ...\`), and MCP JSON-RPC 2.0 (\`POST ${origin}/api/mcp\`).

## Blocking Pre-Flight Pattern for Embodied & Autonomous Agents

Autonomous agents operating physical robots or high-frequency transactions follow a three-step blocking loop:

1. **Preflight Governance Check (\`NON_BLOCKING\`)**: Call \`GET ${origin}/api/seked?face=swarm\` or MCP \`triad_eval_seked\` to inspect \`(E, R, C, D, S)\` ratios and confirm \`directive\` is not \`HALT\` or \`WAIT\`.
2. **Shard Lease Acquisition (\`BLOCKING\`)**: Call MCP \`triad_acquire_lock\` (or \`POST ${origin}/api/locks/acquire\`) before modifying shared workspace or actuator state. Do not advance to the next trajectory waypoint until the lease confirms.
3. **Cryptographic Chain Verification (\`NON_BLOCKING\`)**: Read \`triad_get_dag_root\` or \`GET ${origin}/api/logs?view=audits\` to verify \`auditChainValid === true\` and inspect any quarantined resources.

## Discovery Endpoints

| Surface | Path | Format | Purpose |
| :--- | :--- | :--- | :--- |
| Crawl Rules | \`/robots.txt\` | text/plain | Search & bot boundary policy |
| Sitemap | \`/sitemap.xml\` | application/xml | Canonical face & discovery URLs |
| Agent Index | \`/llms.txt\` | text/markdown | Compact agent routing billboard |
| Full Spec | \`/llms-full.txt\` | text/markdown | Full API, CLI & SEKED spec |
| MCP Card | \`/.well-known/mcp.json\` | application/json | JSON-RPC 2.0 tool contract |
| Agent Card | \`/.well-known/agent.json\` | application/json | A2A capability & auth summary |
`;
}

export function attachDiscoveryHeaders(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction
): void {
  if (req.method === 'GET' || req.method === 'HEAD') {
    const origin = resolveSafeOrigin(req);
    res.setHeader(
      'Link',
      [
        `<${origin}/llms.txt>; rel="alternate"; type="text/plain"`,
        `<${origin}/docs/triad-m2m.md>; rel="alternate"; type="text/markdown"`,
        `<${origin}/sitemap.xml>; rel="sitemap"; type="application/xml"`,
        `<${origin}/.well-known/mcp.json>; rel="service-desc"; type="application/json"`,
      ].join(', ')
    );
  }
  next();
}

export function registerDiscoveryRoutes(app: express.Application): void {
  app.all('/robots.txt', (req, res) => {
    if (!enforceOneWayReadOnly(req, res)) return;
    const origin = resolveSafeOrigin(req);
    const body = [
      'User-agent: *',
      'Allow: /',
      'Allow: /llms.txt',
      'Allow: /llms-full.txt',
      'Allow: /docs/triad-m2m.md',
      'Allow: /.well-known/',
      'Allow: /api/spec',
      'Allow: /api/health',
      'Disallow: /api/auth/',
      'Disallow: /api/audit/',
      'Disallow: /api/logs/lock/',
      '',
      `Sitemap: ${origin}/sitemap.xml`,
    ].join('\n');
    res.type('text/plain; charset=utf-8').send(body);
  });

  app.all('/sitemap.xml', (req, res) => {
    if (!enforceOneWayReadOnly(req, res)) return;
    const origin = resolveSafeOrigin(req);
    const lastMod = new Date().toISOString().split('T')[0];
    const entries = [
      { loc: `${origin}/`, changefreq: 'daily', priority: '1.0' },
      { loc: `${origin}/?face=swarm`, changefreq: 'daily', priority: '0.9' },
      { loc: `${origin}/?face=fintech`, changefreq: 'daily', priority: '0.9' },
      { loc: `${origin}/?face=spatial`, changefreq: 'daily', priority: '0.9' },
      { loc: `${origin}/?face=audit`, changefreq: 'daily', priority: '0.9' },
      { loc: `${origin}/?face=ingest`, changefreq: 'daily', priority: '0.9' },
      { loc: `${origin}/llms.txt`, changefreq: 'daily', priority: '0.8' },
      { loc: `${origin}/llms-full.txt`, changefreq: 'daily', priority: '0.8' },
      { loc: `${origin}/docs/triad-m2m.md`, changefreq: 'weekly', priority: '0.8' },
      { loc: `${origin}/.well-known/mcp.json`, changefreq: 'weekly', priority: '0.7' },
      { loc: `${origin}/.well-known/agent.json`, changefreq: 'weekly', priority: '0.7' },
    ];

    const urlXml = entries
      .map(
        (u) =>
          `  <url>\n    <loc>${u.loc}</loc>\n    <lastmod>${lastMod}</lastmod>\n    <changefreq>${u.changefreq}</changefreq>\n    <priority>${u.priority}</priority>\n  </url>`
      )
      .join('\n');

    const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urlXml}\n</urlset>\n`;
    res.type('application/xml; charset=utf-8').send(xml);
  });

  app.all('/llms.txt', (req, res) => {
    if (!enforceOneWayReadOnly(req, res)) return;
    const origin = resolveSafeOrigin(req);
    res.type('text/markdown; charset=utf-8').send(buildLlmsTxt(origin));
  });

  app.all('/llms-full.txt', (req, res) => {
    if (!enforceOneWayReadOnly(req, res)) return;
    const origin = resolveSafeOrigin(req);
    res.type('text/markdown; charset=utf-8').send(buildLlmsFullTxt(origin));
  });

  app.all('/docs/triad-m2m.md', (req, res) => {
    if (!enforceOneWayReadOnly(req, res)) return;
    const origin = resolveSafeOrigin(req);
    res.type('text/markdown; charset=utf-8').send(buildM2mMarkdownDoc(origin));
  });

  app.all('/.well-known/mcp.json', (req, res) => {
    if (!enforceOneWayReadOnly(req, res)) return;
    const origin = resolveSafeOrigin(req);
    res.json({
      schemaVersion: '2024-11-05',
      server: {
        name: 'triadd-mcp-server',
        vendor: 'Veklom',
        endpoint: `${origin}/api/mcp`,
        transport: 'http-jsonrpc-2.0',
        streamEndpoint: `${origin}/api/stream`,
      },
      documentation: {
        llmsTxt: `${origin}/llms.txt`,
        fullSpec: `${origin}/llms-full.txt`,
        markdownGuide: `${origin}/docs/triad-m2m.md`,
        openSpec: `${origin}/api/spec`,
      },
      security: {
        readOnlyToolsPublic: true,
        mutatingToolsAuth: 'Bearer HMAC-SHA256 (scrypt operator claim)',
        humanAuthorizationGate: 'POST /api/audit/:id/authorize',
      },
      tools: [
        { name: 'triad_read_telemetry', executionBehavior: 'NON_BLOCKING', requiresOperatorAuth: false },
        { name: 'triad_get_dag_root', executionBehavior: 'NON_BLOCKING', requiresOperatorAuth: false },
        { name: 'triad_eval_seked', executionBehavior: 'NON_BLOCKING', requiresOperatorAuth: false },
        { name: 'triad_acquire_lock', executionBehavior: 'BLOCKING', requiresOperatorAuth: true },
        { name: 'triad_audit_transaction', executionBehavior: 'BLOCKING', requiresOperatorAuth: true },
      ],
    });
  });

  app.all(['/.well-known/agent.json', '/.well-known/ai-plugin.json'], (req, res) => {
    if (!enforceOneWayReadOnly(req, res)) return;
    const origin = resolveSafeOrigin(req);
    res.json({
      schema_version: 'v1',
      name: 'Triad by Veklom',
      description:
        'Deterministic spatial telemetry, sub-millisecond sharded Redis lock concurrency, Sparse-Dirty Merkle DAG verification, and SEKED 1-of-9 governance kernel.',
      url: origin,
      provider: {
        organization: 'Veklom',
        security_policy: `${origin}/.well-known/security.txt`,
      },
      capabilities: {
        streaming: true,
        sseEndpoint: `${origin}/api/stream`,
        mcpJsonRpc: `${origin}/api/mcp`,
        cliEntrypoint: 'npm run cli -- <group> <action>',
        sekedDeterministicKernel: true,
        ismComplianceProfile: ISM_BASELINE_LABEL,
      },
      discovery: {
        robots: `${origin}/robots.txt`,
        sitemap: `${origin}/sitemap.xml`,
        llmsTxt: `${origin}/llms.txt`,
        llmsFullTxt: `${origin}/llms-full.txt`,
        m2mGuide: `${origin}/docs/triad-m2m.md`,
        mcpManifest: `${origin}/.well-known/mcp.json`,
        apiSpec: `${origin}/api/spec`,
      },
      authentication: {
        readSurface: 'none',
        writeSurface: 'bearer',
        claimEndpoint: `${origin}/api/auth/setup`,
        loginEndpoint: `${origin}/api/auth/login`,
      },
    });
  });

  app.all('/.well-known/security.txt', (req, res) => {
    if (!enforceOneWayReadOnly(req, res)) return;
    const origin = resolveSafeOrigin(req);
    const expires = new Date(Date.now() + 180 * 24 * 60 * 60 * 1000).toISOString();
    const text = [
      `Canonical: ${origin}/.well-known/security.txt`,
      `Policy: ${origin}/.well-known/agent.json`,
      `Preferred-Languages: en`,
      `Expires: ${expires}`,
      `# Baseline: ${ISM_BASELINE_LABEL}`,
    ].join('\n');
    res.type('text/plain; charset=utf-8').send(text);
  });

  app.all('/api/discovery', (req, res) => {
    if (!enforceOneWayReadOnly(req, res)) return;
    const origin = resolveSafeOrigin(req);
    res.json({
      engine: 'Triad by Veklom',
      mode: 'one-way-m2m-billboard',
      origin,
      endpoints: M2M_DISCOVERY_CATALOG.map((item) => ({
        ...item,
        url: `${origin}${item.path}`,
      })),
    });
  });
}
