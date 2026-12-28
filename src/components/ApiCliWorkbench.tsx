import React, { useMemo, useState } from 'react';
import { Check, Copy, Globe, Play, ShieldAlert, Terminal } from 'lucide-react';
import {
  LIFECYCLE_STAGES,
  TRIAD_OPERATION_CATALOG,
  type LifecycleStage,
  type TriadOperationSpec,
} from '../lib/triadApiCliSpec';
import type { ActiveLock, AuditRecord, OperatorAuthStatus } from '../types/triad';

interface ApiCliWorkbenchProps {
  authToken: string | null;
  authStatus: OperatorAuthStatus;
  activeLocks: Record<string, ActiveLock>;
  latestAudit: AuditRecord | null;
  onOpenAuthModal: () => void;
  onSyncFromServer: () => Promise<void>;
}

interface ExecutionResult {
  status: number | string;
  ok: boolean;
  durationMs: number;
  endpointLabel: string;
  cliExecuted: string;
  payloadText: string;
  timestamp: string;
}

function tokenizeCliInput(raw: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
    } else {
      current += ch;
    }
  }
  if (current.length > 0) tokens.push(current);
  return tokens;
}

function parseFlags(tokens: string[]): { positional: string[]; flags: Record<string, string | boolean> } {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok.startsWith('--')) {
      const eq = tok.indexOf('=');
      if (eq !== -1) {
        flags[tok.slice(2, eq)] = tok.slice(eq + 1);
      } else {
        const key = tok.slice(2);
        const nxt = tokens[i + 1];
        if (nxt && !nxt.startsWith('--')) {
          flags[key] = nxt;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(tok);
    }
  }
  return { positional, flags };
}

export const ApiCliWorkbench: React.FC<ApiCliWorkbenchProps> = ({
  authToken,
  authStatus,
  activeLocks,
  latestAudit,
  onOpenAuthModal,
  onSyncFromServer,
}) => {
  const [selectedStage, setSelectedStage] = useState<LifecycleStage>('get');
  const stageOps = useMemo(
    () => TRIAD_OPERATION_CATALOG.filter((op) => op.stage === selectedStage),
    [selectedStage]
  );

  const [selectedOpId, setSelectedOpId] = useState<string>('get-health');
  const activeOp: TriadOperationSpec = useMemo(
    () => TRIAD_OPERATION_CATALOG.find((o) => o.id === selectedOpId) || stageOps[0],
    [selectedOpId, stageOps]
  );

  const firstLockKey = Object.keys(activeLocks)[0] || 'lock:inventory_sku_993:b0';
  const latestAuditId = latestAudit?.id || '';

  const resolvedPath = useMemo(() => {
    if (activeOp.id === 'locks-release' || activeOp.id === 'locks-release-post') {
      return activeOp.id === 'locks-release'
        ? `/api/logs/lock/${encodeURIComponent(firstLockKey)}`
        : activeOp.path;
    }
    if (activeOp.id === 'locks-status') {
      return `/api/locks/status/${encodeURIComponent(firstLockKey)}`;
    }
    if (activeOp.id === 'audit-authorize') {
      return `/api/audit/${encodeURIComponent(latestAuditId || '<audit-id>')}/authorize`;
    }
    return activeOp.path;
  }, [activeOp, firstLockKey, latestAuditId]);

  const resolvedCli = useMemo(() => {
    if (activeOp.id === 'locks-release' || activeOp.id === 'locks-release-post') {
      return `triad locks release --key ${firstLockKey}`;
    }
    if (activeOp.id === 'locks-status') {
      return `triad locks status --key ${firstLockKey}`;
    }
    if (activeOp.id === 'audit-authorize') {
      return `triad audit authorize --id ${latestAuditId || '<audit-id>'} --decision APPROVE_OVERRIDE --confirm-resource inventory_sku_993 --note "Verified telemetry recovery"`;
    }
    return activeOp.cliCommand;
  }, [activeOp, firstLockKey, latestAuditId]);

  const [requestBodyText, setRequestBodyText] = useState<string>(
    activeOp.sampleBody ? JSON.stringify(activeOp.sampleBody, null, 2) : ''
  );
  const [cliInput, setCliInput] = useState<string>('triad get health');
  const [copyMode, setCopyMode] = useState<'cli' | 'curl'>('cli');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<ExecutionResult | null>(null);

  const handleSelectStage = (stage: LifecycleStage) => {
    setSelectedStage(stage);
    const first = TRIAD_OPERATION_CATALOG.find((o) => o.stage === stage);
    if (first) {
      setSelectedOpId(first.id);
      setRequestBodyText(first.sampleBody ? JSON.stringify(first.sampleBody, null, 2) : '');
      setCliInput(first.cliCommand);
    }
  };

  const handleSelectOp = (op: TriadOperationSpec) => {
    setSelectedOpId(op.id);
    setRequestBodyText(op.sampleBody ? JSON.stringify(op.sampleBody, null, 2) : '');
    if (op.id === 'locks-release' || op.id === 'locks-release-post') {
      setCliInput(`triad locks release --key ${firstLockKey}`);
    } else if (op.id === 'locks-status') {
      setCliInput(`triad locks status --key ${firstLockKey}`);
    } else if (op.id === 'audit-authorize') {
      setCliInput(
        `triad audit authorize --id ${latestAuditId || '<audit-id>'} --decision APPROVE_OVERRIDE --confirm-resource inventory_sku_993 --note "Verified telemetry recovery"`
      );
    } else {
      setCliInput(op.cliCommand);
    }
  };

  const originUrl = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000';

  const curlPreview = useMemo(() => {
    if (activeOp.method === 'SSE') {
      return `curl -N ${originUrl}${resolvedPath}`;
    }
    const lines = [`curl -X ${activeOp.method} "${originUrl}${resolvedPath}"`];
    if (activeOp.requiresAuth) {
      lines.push(`  -H "Authorization: Bearer <TRIAD_TOKEN>"`);
    }
    if (activeOp.method === 'POST' && requestBodyText.trim()) {
      lines.push(`  -H "Content-Type: application/json"`);
      lines.push(`  -d '${requestBodyText.replace(/\s+/g, ' ').trim()}'`);
    }
    return lines.join(' \\\n');
  }, [activeOp.method, activeOp.requiresAuth, originUrl, requestBodyText, resolvedPath]);

  const executeHttpCall = async (
    method: 'GET' | 'POST' | 'DELETE',
    path: string,
    bodyObj?: unknown,
    cliLabel?: string
  ) => {
    setRunning(true);
    const started = performance.now();
    try {
      const headers: Record<string, string> = { Accept: 'application/json, text/plain, application/xml, text/markdown, */*' };
      if (authToken) headers.Authorization = `Bearer ${authToken}`;
      if (bodyObj !== undefined) headers['Content-Type'] = 'application/json';

      const res = await fetch(path, {
        method,
        headers,
        body: bodyObj !== undefined ? JSON.stringify(bodyObj) : undefined,
      });
      const durationMs = parseFloat((performance.now() - started).toFixed(2));
      const rawText = await res.text();
      let formatted = rawText;
      try {
        formatted = JSON.stringify(JSON.parse(rawText), null, 2);
      } catch {}

      setResult({
        status: res.status,
        ok: res.ok,
        durationMs,
        endpointLabel: `${method} ${path}`,
        cliExecuted: cliLabel || resolvedCli,
        payloadText: formatted,
        timestamp: new Date().toLocaleTimeString([], { hour12: false }),
      });

      if (res.ok && method !== 'GET') {
        await onSyncFromServer();
      }
    } catch (err) {
      setResult({
        status: 'NET_ERR',
        ok: false,
        durationMs: parseFloat((performance.now() - started).toFixed(2)),
        endpointLabel: `${method} ${path}`,
        cliExecuted: cliLabel || resolvedCli,
        payloadText: JSON.stringify(
          { error: err instanceof Error ? err.message : 'Request failed' },
          null,
          2
        ),
        timestamp: new Date().toLocaleTimeString([], { hour12: false }),
      });
    } finally {
      setRunning(false);
    }
  };

  const handleRunSelectedApi = async () => {
    if (activeOp.method === 'SSE') {
      setResult({
        status: 'STREAM',
        ok: true,
        durationMs: 0,
        endpointLabel: `SSE ${resolvedPath}`,
        cliExecuted: resolvedCli,
        payloadText:
          'Live SSE stream /api/stream is subscribed automatically in the Stream panel below.\nFrom terminal run: npm run cli -- stream --limit 5',
        timestamp: new Date().toLocaleTimeString([], { hour12: false }),
      });
      return;
    }

    let parsedBody: unknown = undefined;
    if (activeOp.method === 'POST' && requestBodyText.trim()) {
      try {
        parsedBody = JSON.parse(requestBodyText);
      } catch (e) {
        setResult({
          status: 400,
          ok: false,
          durationMs: 0,
          endpointLabel: `${activeOp.method} ${resolvedPath}`,
          cliExecuted: resolvedCli,
          payloadText: JSON.stringify(
            { error: `Invalid JSON body: ${e instanceof Error ? e.message : 'Syntax error'}` },
            null,
            2
          ),
          timestamp: new Date().toLocaleTimeString([], { hour12: false }),
        });
        return;
      }
    }

    await executeHttpCall(activeOp.method, resolvedPath, parsedBody, resolvedCli);
  };

  const handleRunCliCommand = async (e: React.FormEvent) => {
    e.preventDefault();
    const raw = cliInput.trim();
    if (!raw) return;

    const tokens = tokenizeCliInput(raw);
    const cleanedTokens = tokens[0] === 'triad' ? tokens.slice(1) : tokens;
    const { positional, flags } = parseFlags(cleanedTokens);
    const [group, action, arg3] = positional;

    if (group === 'onboard') {
      if (action === 'preflight') {
        await executeHttpCall('GET', '/api/onboard/preflight', undefined, raw);
        return;
      }
      if (action === 'activate') {
        const signedToken = typeof flags.token === 'string' ? flags.token : arg3 || '';
        await executeHttpCall('POST', '/api/license/validate', { signedToken }, raw);
        return;
      }
    }
    if (group === 'auth' && action === 'status') {
      await executeHttpCall('GET', '/api/auth/status', undefined, raw);
      return;
    }
    if (group === 'auth' && action === 'logout') {
      await executeHttpCall('POST', '/api/auth/logout', undefined, raw);
      return;
    }
    if (group === 'get') {
      if (action === 'health') {
        await executeHttpCall('GET', '/api/health', undefined, raw);
        return;
      }
      if (action === 'compliance') {
        const q = typeof flags.profile === 'string' ? `?profile=${encodeURIComponent(flags.profile)}` : '';
        await executeHttpCall('GET', `/api/compliance/status${q}`, undefined, raw);
        return;
      }
      if (action === 'db-health') {
        await executeHttpCall('GET', '/api/db/verify', undefined, raw);
        return;
      }
      if (action === 'discovery') {
        await executeHttpCall('GET', '/api/discovery', undefined, raw);
        return;
      }
      if (action === 'spec') {
        const q = typeof flags.stage === 'string' ? `?stage=${encodeURIComponent(flags.stage)}` : '';
        await executeHttpCall('GET', `/api/spec${q}`, undefined, raw);
        return;
      }
      if (action === 'telemetry') {
        await executeHttpCall('GET', '/api/logs', undefined, raw);
        return;
      }
      if (action === 'locks') {
        await executeHttpCall('GET', '/api/logs?view=locks', undefined, raw);
        return;
      }
      if (action === 'audits') {
        await executeHttpCall('GET', '/api/logs?view=audits', undefined, raw);
        return;
      }
      if (action === 'seked') {
        const params = new URLSearchParams();
        if (typeof flags.face === 'string') params.set('face', flags.face);
        if (typeof flags.profile === 'string') params.set('profile', flags.profile);
        const q = params.toString() ? `?${params.toString()}` : '';
        await executeHttpCall('GET', `/api/seked${q}`, undefined, raw);
        return;
      }
      if (action === 'dag-root') {
        await executeHttpCall(
          'POST',
          '/api/mcp',
          { jsonrpc: '2.0', method: 'tools/call', params: { name: 'triad_get_dag_root', arguments: {} }, id: 1 },
          raw
        );
        return;
      }
    }
    if (group === 'locks') {
      if (action === 'acquire') {
        await executeHttpCall(
          'POST',
          '/api/locks/acquire',
          {
            resourceId: typeof flags.resource === 'string' ? flags.resource : 'inventory_sku_993',
            strategy: typeof flags.strategy === 'string' ? flags.strategy : 'SHARDED_TRIAD',
            shardCount: typeof flags.shards === 'string' ? parseInt(flags.shards, 10) || 4 : 4,
            ttlMs: typeof flags.ttl === 'string' ? parseInt(flags.ttl, 10) || 12000 : 12000,
          },
          raw
        );
        return;
      }
      if (action === 'renew') {
        const key = typeof flags.key === 'string' ? flags.key : arg3 || firstLockKey;
        const clientId = typeof flags.owner === 'string' ? flags.owner : activeLocks[key]?.clientId;
        const ttlMs = typeof flags.ttl === 'string' ? parseInt(flags.ttl, 10) || 12000 : 12000;
        await executeHttpCall('POST', '/api/locks/renew', { key, clientId, ttlMs }, raw);
        return;
      }
      if (action === 'status') {
        const key = typeof flags.key === 'string' ? flags.key : arg3 || firstLockKey;
        await executeHttpCall('GET', `/api/locks/status/${encodeURIComponent(key)}`, undefined, raw);
        return;
      }
      if (action === 'ingest') {
        await executeHttpCall(
          'POST',
          '/api/logs',
          {
            key: typeof flags.key === 'string' ? flags.key : 'lock:payment_charge:115:b1',
            operation: 'TELEMETRY_PING',
            type: typeof flags.type === 'string' ? flags.type : 'info',
            latency: typeof flags.latency === 'string' ? parseFloat(flags.latency) || 0.12 : 0.12,
            duration: typeof flags.ttl === 'string' ? parseInt(flags.ttl, 10) || 12000 : 12000,
          },
          raw
        );
        return;
      }
      if (action === 'release') {
        const key = typeof flags.key === 'string' ? flags.key : arg3 || firstLockKey;
        const clientId = typeof flags.owner === 'string' ? flags.owner : activeLocks[key]?.clientId;
        await executeHttpCall('POST', '/api/locks/release', { key, clientId }, raw);
        return;
      }
      if (action === 'flush') {
        await executeHttpCall('DELETE', '/api/logs', undefined, raw);
        return;
      }
    }
    if (group === 'telemetry' && action === 'step') {
      const nodeId = typeof flags.node === 'string' ? flags.node : 'node-01';
      const x = typeof flags.x === 'string' ? parseFloat(flags.x) : 1.25;
      const y = typeof flags.y === 'string' ? parseFloat(flags.y) : 0.75;
      const z = typeof flags.z === 'string' ? parseFloat(flags.z) : -0.4;
      const signalAgeMs = typeof flags['age-ms'] === 'string' ? parseInt(flags['age-ms'], 10) || 12 : 12;
      const isImpulse = Boolean(flags.impulse);
      await executeHttpCall(
        'POST',
        '/api/telemetry/step',
        {
          dtSec: 0.05,
          deadbandEnabled: true,
          priorityDropperEnabled: true,
          nodes: [{ nodeId, pReal: [x, y, z], isImpulse, signalAgeMs }],
        },
        raw
      );
      return;
    }
    if (group === 'audit') {
      if (action === 'run') {
        await executeHttpCall(
          'POST',
          '/api/audit',
          {
            targetResource: typeof flags.resource === 'string' ? flags.resource : 'lock:inventory_sku_993:b2',
            ismProfile: typeof flags.profile === 'string' ? flags.profile : 'ISM_SECRET',
            forceAnomaly: Boolean(flags['drift-fault']),
            simulateInjection: Boolean(flags['injection-test']),
          },
          raw
        );
        return;
      }
      if (action === 'verify-chain') {
        await executeHttpCall('GET', '/api/audit/verify-chain', undefined, raw);
        return;
      }
      if (action === 'authorize') {
        const auditId = typeof flags.id === 'string' ? flags.id : latestAuditId;
        if (!auditId) {
          setResult({
            status: 400,
            ok: false,
            durationMs: 0,
            endpointLabel: 'CLI parameter error',
            cliExecuted: raw,
            payloadText: JSON.stringify(
              { error: 'Missing --id <auditId> (no persisted audit record available yet).' },
              null,
              2
            ),
            timestamp: new Date().toLocaleTimeString([], { hour12: false }),
          });
          return;
        }
        const decision = typeof flags.decision === 'string' ? flags.decision : 'APPROVE_OVERRIDE';
        const justification = typeof flags.note === 'string' ? flags.note : 'Verified via Triad CLI';
        const confirmResourceId =
          typeof flags['confirm-resource'] === 'string' ? flags['confirm-resource'] : undefined;
        await executeHttpCall(
          'POST',
          `/api/audit/${encodeURIComponent(auditId)}/authorize`,
          { decision, justification, ...(confirmResourceId ? { confirmResourceId } : {}) },
          raw
        );
        return;
      }
    }
    if (group === 'seked') {
      if (action === 'eval') {
        await executeHttpCall(
          'POST',
          '/api/seked/evaluate',
          {
            e: typeof flags.e === 'string' ? Number(flags.e) : 8,
            r: typeof flags.r === 'string' ? Number(flags.r) : 1,
            c: typeof flags.c === 'string' ? Number(flags.c) : 9,
            d: typeof flags.d === 'string' ? Number(flags.d) : 7,
            s: typeof flags.s === 'string' ? Number(flags.s) : 8,
            profile: typeof flags.profile === 'string' ? flags.profile : 'triad_runtime',
            face: typeof flags.face === 'string' ? flags.face : 'swarm',
          },
          raw
        );
        return;
      }
      if (action === 'verify-100k') {
        await executeHttpCall(
          'POST',
          '/api/seked/verify-100k',
          {
            profile: typeof flags.profile === 'string' ? flags.profile : 'triad_runtime',
          },
          raw
        );
        return;
      }
    }
    if (group === 'mcp') {
      if (action === 'initialize' || action === 'list') {
        const method = action === 'initialize' ? 'initialize' : 'tools/list';
        await executeHttpCall(
          'POST',
          '/api/mcp',
          { jsonrpc: '2.0', method, params: {}, id: 1 },
          raw
        );
        return;
      }
      if (action === 'call') {
        const toolName = arg3 || (typeof flags.tool === 'string' ? flags.tool : 'triad_read_telemetry');
        let args: Record<string, unknown> = {};
        if (typeof flags.json === 'string' && flags.json.trim()) {
          try {
            args = JSON.parse(flags.json);
          } catch {
            setResult({
              status: 400,
              ok: false,
              durationMs: 0,
              endpointLabel: 'CLI parse error',
              cliExecuted: raw,
              payloadText: JSON.stringify({ error: 'Invalid --json argument payload.' }, null, 2),
              timestamp: new Date().toLocaleTimeString([], { hour12: false }),
            });
            return;
          }
        }
        await executeHttpCall(
          'POST',
          '/api/mcp',
          { jsonrpc: '2.0', method: 'tools/call', params: { name: toolName, arguments: args }, id: 2 },
          raw
        );
        return;
      }
    }

    setResult({
      status: 'HELP',
      ok: false,
      durationMs: 0,
      endpointLabel: 'triad CLI parser',
      cliExecuted: raw,
      payloadText: JSON.stringify(
        {
          error: `Unrecognized interactive command '${raw}'.`,
          supportedGroups: [
            'triad onboard preflight | activate --token <signedToken>',
            'triad auth status | logout',
            'triad get health | compliance | db-health | discovery | spec | telemetry | locks | audits | dag-root | seked',
            'triad locks acquire | renew | status | release | ingest | flush',
            'triad telemetry step --node <id> --x <m> --y <m> --z <m>',
            'triad audit run | verify-chain | authorize',
            'triad seked eval | verify-100k',
            'triad mcp initialize | list | call <toolName>',
          ],
        },
        null,
        2
      ),
      timestamp: new Date().toLocaleTimeString([], { hour12: false }),
    });
  };

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(id);
    setTimeout(() => setCopiedKey(null), 1600);
  };

  const copyPayload =
    copyMode === 'cli'
      ? `npm run cli -- ${resolvedCli.replace(/^triad\s+/, '')}`
      : curlPreview;

  return (
    <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-3.5 space-y-3">
      {/* Header & Session Context */}
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-slate-200 flex items-center gap-1.5">
          <Terminal className="w-3.5 h-3.5 text-cyan-400" />
          API & CLI Family Lifecycle
        </span>
        <span className="font-mono text-[10px] text-slate-400 tabular-nums">
          {authStatus.authenticated ? `Bearer: ${authStatus.operatorId}` : 'Unauthenticated Read Mode'}
        </span>
      </div>

      {/* 5-Stage Lifecycle Stepper */}
      <div className="grid grid-cols-5 gap-1 p-1 bg-[#0B0F17] border border-slate-800 rounded-md">
        {LIFECYCLE_STAGES.map((st) => (
          <button
            key={st.id}
            onClick={() => handleSelectStage(st.id)}
            className={`px-1.5 py-1.5 rounded text-[10px] font-medium whitespace-nowrap truncate transition-colors cursor-pointer ${
              selectedStage === st.id
                ? 'bg-cyan-500 text-slate-950 font-semibold'
                : 'text-slate-400 hover:text-white'
            }`}
            title={st.description}
          >
            {st.label}
          </button>
        ))}
      </div>

      {/* Operation Selector within Active Stage */}
      <div className="grid grid-cols-2 gap-1.5">
        {stageOps.map((op) => {
          const isSelected = activeOp.id === op.id;
          return (
            <button
              key={op.id}
              onClick={() => handleSelectOp(op)}
              className={`p-2 rounded border text-left transition-colors cursor-pointer ${
                isSelected
                  ? 'bg-cyan-950/40 border-cyan-600 text-white'
                  : 'bg-[#0B0F17] border-slate-800 text-slate-300 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-1 font-mono text-[10px]">
                <span
                  className={
                    op.method === 'GET'
                      ? 'text-emerald-400'
                      : op.method === 'DELETE'
                        ? 'text-rose-400'
                        : 'text-cyan-400'
                  }
                >
                  {op.method}
                </span>
                {op.requiresAuth && (
                  <span className="text-amber-400">AUTH</span>
                )}
              </div>
              <div className="text-[11px] font-medium mt-0.5 truncate">{op.title}</div>
            </button>
          );
        })}
      </div>

      {/* Interactive CLI Prompt (runs directly against live engine) */}
      <form onSubmit={handleRunCliCommand} className="space-y-1.5">
        <div className="flex items-center justify-between text-[11px] text-slate-400">
          <span>Interactive CLI Command</span>
          <span className="font-mono text-[10px] text-slate-500 truncate max-w-[260px]">
            {activeOp.cliSyntax}
          </span>
        </div>
        <div className="flex items-center gap-1.5">
          <div className="relative flex-1">
            <span className="absolute left-2.5 top-1/2 -translate-y-1/2 font-mono text-xs text-cyan-400">
              $
            </span>
            <input
              type="text"
              value={cliInput}
              onChange={(e) => setCliInput(e.target.value)}
              placeholder="triad get telemetry"
              aria-label="Triad CLI command input"
              className="w-full bg-[#0B0F17] border border-slate-800 rounded pl-6 pr-2.5 py-1.5 font-mono text-[11px] text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </div>
          <button
            type="submit"
            disabled={running}
            className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-white whitespace-nowrap shrink-0 cursor-pointer"
          >
            Run CLI
          </button>
        </div>
      </form>

      {/* Synchronized API Endpoint & Body Editor */}
      <div className="bg-[#0B0F17] border border-slate-800 rounded p-2.5 space-y-2">
        <div className="flex items-center justify-between gap-2">
          <div className="font-mono text-[11px] text-slate-200 truncate">
            <span className="text-cyan-400 font-semibold mr-1.5">{activeOp.method}</span>
            <span>{resolvedPath}</span>
          </div>
          <button
            type="button"
            disabled={running}
            onClick={handleRunSelectedApi}
            className="px-2.5 py-1 rounded bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 text-[11px] font-semibold flex items-center gap-1 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Play className="w-3 h-3" />
            <span>{running ? 'Running...' : 'Execute API'}</span>
          </button>
        </div>

        <p className="text-[11px] text-slate-400 leading-snug">{activeOp.summary}</p>

        {activeOp.method === 'POST' && (
          <textarea
            rows={4}
            value={requestBodyText}
            onChange={(e) => setRequestBodyText(e.target.value)}
            aria-label="API JSON Request Body"
            className="w-full bg-[#070A0F] border border-slate-800 rounded p-2 font-mono text-[10px] text-slate-200 focus:outline-none focus:border-cyan-500"
          />
        )}

        {/* Synchronized CLI / cURL Copy Bar */}
        <div className="pt-1.5 border-t border-slate-800/80 space-y-1.5">
          <div className="flex items-center justify-between">
            <div className="flex gap-1 bg-[#070A0F] p-0.5 rounded border border-slate-800">
              {(['cli', 'curl'] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setCopyMode(m)}
                  className={`px-2 py-0.5 text-[10px] rounded font-mono uppercase cursor-pointer ${
                    copyMode === m ? 'bg-slate-800 text-cyan-300 font-semibold' : 'text-slate-500'
                  }`}
                >
                  {m === 'cli' ? 'Terminal CLI' : 'cURL'}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => handleCopy(copyMode, copyPayload)}
              className="flex items-center gap-1 text-[10px] text-slate-400 hover:text-white cursor-pointer"
            >
              {copiedKey === copyMode ? (
                <>
                  <Check className="w-3 h-3 text-emerald-400" />
                  <span className="text-emerald-400">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3 h-3" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>
          <pre className="font-mono text-[10px] text-slate-300 bg-[#070A0F] border border-slate-800 rounded p-2 overflow-x-auto whitespace-pre-wrap">
            {copyPayload}
          </pre>
        </div>
      </div>

      {/* Live Response Inspector */}
      {result && (
        <div className="bg-[#0B0F17] border border-slate-800 rounded p-2.5 space-y-2">
          <div className="flex items-center justify-between gap-2 font-mono text-[10px] tabular-nums">
            <div className="flex items-center gap-2 truncate">
              <span className={result.ok ? 'text-emerald-400 font-semibold' : 'text-rose-400 font-semibold'}>
                HTTP {result.status}
              </span>
              <span className="text-slate-400 truncate">{result.endpointLabel}</span>
            </div>
            <span className="text-cyan-400 shrink-0">{result.durationMs}ms</span>
          </div>

          {result.status === 401 && !authStatus.authenticated && (
            <div className="flex items-center justify-between bg-amber-950/30 border border-amber-800/60 rounded px-2.5 py-1.5 text-[11px]">
              <span className="text-amber-300 flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5" />
                Operator session required for this endpoint.
              </span>
              <button
                type="button"
                onClick={onOpenAuthModal}
                className="text-cyan-400 font-semibold hover:underline cursor-pointer"
              >
                Sign in
              </button>
            </div>
          )}

          <pre className="font-mono text-[10px] text-slate-300 max-h-48 overflow-y-auto whitespace-pre-wrap bg-[#070A0F] border border-slate-800 rounded p-2">
            {result.payloadText}
          </pre>
        </div>
      )}

      {/* One-Way M2M & Crawler Discovery Billboards */}
      <div className="bg-[#0B0F17] border border-slate-800 rounded p-2.5 space-y-2">
        <div className="flex items-center justify-between gap-2">
          <span className="text-[11px] font-medium text-slate-200 flex items-center gap-1.5">
            <Globe className="w-3.5 h-3.5 text-cyan-400" />
            M2M Discovery Billboards (Read-Only)
          </span>
          <span className="font-mono text-[10px] text-slate-500">GET/HEAD · 405 on writes</span>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
          {[
            '/llms.txt',
            '/llms-full.txt',
            '/docs/triad-m2m.md',
            '/sitemap.xml',
            '/robots.txt',
            '/.well-known/mcp.json',
            '/.well-known/agent.json',
            '/.well-known/security.txt',
            '/api/discovery',
          ].map((path) => (
            <div
              key={path}
              className="flex items-center justify-between gap-1 px-2 py-1 rounded bg-[#070A0F] border border-slate-800 text-[10px] font-mono"
            >
              <button
                type="button"
                onClick={() => executeHttpCall('GET', path, undefined, `curl -s "${originUrl}${path}"`)}
                className="text-cyan-300 hover:text-cyan-200 truncate text-left cursor-pointer"
                title={`Inspect ${path}`}
              >
                {path}
              </button>
              <button
                type="button"
                onClick={() => handleCopy(`billboard:${path}`, `${originUrl}${path}`)}
                className="text-slate-500 hover:text-white shrink-0 cursor-pointer"
                title={`Copy ${originUrl}${path}`}
                aria-label={`Copy ${path} URL`}
              >
                {copiedKey === `billboard:${path}` ? (
                  <Check className="w-3 h-3 text-emerald-400" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
