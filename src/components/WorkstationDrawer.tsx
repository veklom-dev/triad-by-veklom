import React, { useState } from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  Line,
} from 'recharts';
import {
  Activity,
  Code,
  Database,
  Lock,
  RefreshCw,
  Search,
  ShieldCheck,
  Terminal,
  Trash2,
  X,
  Zap,
} from 'lucide-react';
import type {
  ActiveLock,
  AuditRecord,
  CustomAuditThresholds,
  EdgeRoutingConfig,
  IsmBaselineProfile,
  LicenseState,
  LogEntry,
  McpTraceEntry,
  OperatorAuthStatus,
  ProductFace,
  RingBufferSlot,
  SekedEvaluation,
  SekedRuleProfile,
  SimulationTick,
  SpatialNodeState,
  StreamEventFrame,
  TriadMetricsSnapshot,
} from '../types/triad';
import { AuditConsensusFlowD3 } from './AuditConsensusFlowD3';
import { ApiCliWorkbench } from './ApiCliWorkbench';
import { SekedKernelPanel } from './SekedKernelPanel';
import { ISM_BASELINE_LABEL } from '../lib/triadApiCliSpec';

export type DrawerTab = 'analytics' | 'locks' | 'audit' | 'seked' | 'ingest';

interface WorkstationDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  activeTab: DrawerTab;
  onTabChange: (tab: DrawerTab) => void;
  activeFace: ProductFace;
  license: LicenseState;
  nodes: SpatialNodeState[];
  selectedNodeId: string | null;
  history: SimulationTick[];
  logs: LogEntry[];
  activeLocks: Record<string, ActiveLock>;
  audits: AuditRecord[];
  mcpTraces: McpTraceEntry[];
  streamFrames: StreamEventFrame[];
  ringBuffer: RingBufferSlot[];
  metrics: TriadMetricsSnapshot;
  customThresholds: CustomAuditThresholds;
  onUpdateThresholds: (next: CustomAuditThresholds) => void;
  edgeConfig: EdgeRoutingConfig;
  onUpdateEdgeConfig: (next: EdgeRoutingConfig) => void;
  stats: {
    cumulativeAcquires: number;
    cumulativeSuccesses: number;
    cumulativeFailures: number;
    cumulativeExpirations: number;
  };
  dataSourceMode: 'api' | 'pasted';
  onDataSourceChange: (mode: 'api' | 'pasted') => void;
  apiConnectionStatus: 'connecting' | 'connected' | 'error';
  backendErrors?: { redis: string | null; core: string | null };
  onAcquireLock: (strategy: 'SHARDED_TRIAD' | 'SET_NX_PX' | 'EVALSHA') => void;
  onRenewLock?: (key: string, clientId: string) => void;
  onForceEvictLock: (key: string) => void;
  onStepTelemetry?: () => void;
  onVerifyAuditChain?: () => void;
  onResetAll: () => void;
  onClearLogs: () => void;
  onClearStreamFrames: () => void;
  onPasteTelemetry: (jsonText: string) => string | null;
  ismProfile: IsmBaselineProfile;
  onChangeIsmProfile: (profile: IsmBaselineProfile) => void;
  onRunAudit: (forceAnomaly: boolean, simulateInjection?: boolean) => void;
  authToken: string | null;
  authStatus: OperatorAuthStatus;
  auditChainValid: boolean;
  quarantinedResources: string[];
  onAuthorizeAudit: (
    auditId: string,
    decision: 'APPROVE_OVERRIDE' | 'CONFIRM_BLOCK',
    justification: string,
    confirmResourceId?: string
  ) => Promise<boolean>;
  onOpenAuthModal: () => void;
  onSyncFromServer: () => Promise<void>;
  onCallMcpTool: (toolName: string, args: Record<string, unknown>) => void;
  onCallMcpMethod: (method: 'initialize' | 'tools/list') => void;
  onOpenLicenseModal: () => void;
  sekedEvaluation: SekedEvaluation;
  sekedProfile: SekedRuleProfile;
  onChangeSekedProfile: (profile: SekedRuleProfile) => void;
}

const LUA_AND_SHARD_INSPECTOR: Record<string, { title: string; lines: Array<{ code: string; desc: string; perf: string }> }> = {
  sharded: {
    title: 'Triad Sub-Bucket Sharded Lock (SET NX PX)',
    lines: [
      { code: 'shard_id = fnv1a_hash(resource_id .. hrtime_ns) % N_s', desc: 'Distributes contention across N_s independent sub-buckets (b0..b15).', perf: '0.02ms' },
      { code: 'lock_key = "lock:" .. resource_id .. ":b" .. shard_id', desc: 'Deterministic sharded key eliminates single-key thread serialization.', perf: 'O(1)' },
      { code: 'SET lock_key client_token NX PX ttl_ms', desc: 'Single atomic Redis command replaces multi-step Lua evaluation.', perf: '0.12ms' },
      { code: 'if not acquired then return FAST_FAIL(0.35ms) end', desc: 'Immediate non-blocking fast-fail prevents worker queue buildup.', perf: '0.35ms' },
    ],
  },
  acquire: {
    title: 'Legacy Monolithic Lock (acquire.lua)',
    lines: [
      { code: 'if redis.call("exists", KEYS[1]) == 0 then', desc: 'Monolithic existence lookup blocks single-threaded Redis event loop.', perf: 'O(1)' },
      { code: '  redis.call("set", KEYS[1], ARGV[1])', desc: 'Assigns client token on unsharded keyspace.', perf: 'O(1)' },
      { code: '  redis.call("pexpire", KEYS[1], ARGV[2])', desc: 'Applies millisecond TTL lease; 12.80ms P99 spikes under contention.', perf: '12.8ms' },
      { code: 'end', desc: 'End monolithic script block.', perf: 'Meta' },
    ],
  },
  release: {
    title: 'Ownership-Verified Release (release.lua)',
    lines: [
      { code: 'if redis.call("get", KEYS[1]) == ARGV[1] then', desc: 'Verifies caller owns the active lease token before eviction.', perf: 'O(1)' },
      { code: '  return redis.call("del", KEYS[1])', desc: 'Atomically deletes key to free shard slot.', perf: 'O(1)' },
      { code: 'else return 0 end', desc: 'Prevents stale worker from releasing another client lease.', perf: 'O(1)' },
    ],
  },
};

export const WorkstationDrawer: React.FC<WorkstationDrawerProps> = ({
  isOpen,
  onClose,
  activeTab,
  onTabChange,
  license,
  nodes,
  selectedNodeId,
  history,
  logs,
  activeLocks,
  audits,
  mcpTraces,
  streamFrames,
  ringBuffer,
  metrics,
  customThresholds,
  onUpdateThresholds,
  edgeConfig,
  onUpdateEdgeConfig,
  stats,
  dataSourceMode,
  onDataSourceChange,
  apiConnectionStatus,
  backendErrors,
  onAcquireLock,
  onRenewLock,
  onForceEvictLock,
  onStepTelemetry,
  onVerifyAuditChain,
  onResetAll,
  onClearLogs,
  onClearStreamFrames,
  onPasteTelemetry,
  ismProfile,
  onChangeIsmProfile,
  onRunAudit,
  authToken,
  authStatus,
  auditChainValid,
  quarantinedResources,
  onAuthorizeAudit,
  onOpenAuthModal,
  onSyncFromServer,
  onCallMcpTool,
  onCallMcpMethod,
  onOpenLicenseModal,
  activeFace,
  sekedEvaluation,
  sekedProfile,
  onChangeSekedProfile,
}) => {
  const [chartView, setChartView] = useState<'latency' | 'throughput' | 'sparse'>('latency');
  const [scriptKey, setScriptKey] = useState<'sharded' | 'acquire' | 'release'>('sharded');
  const [selectedLine, setSelectedLine] = useState<number>(0);
  const [logSearch, setLogSearch] = useState('');
  const [logFilter, setLogFilter] = useState<'all' | 'success' | 'failed' | 'expired' | 'system'>('all');
  const [pastedText, setPastedText] = useState('');
  const [pasteError, setPasteError] = useState<string | null>(null);
  const [bitmask, setBitmask] = useState<number>(0b1011); // PosX, PosY, VelZ enabled
  const [selectedMcpTraceId, setSelectedMcpTraceId] = useState<string | null>(null);
  const [approvalNote, setApprovalNote] = useState('');
  const [confirmResourceInput, setConfirmResourceInput] = useState('');
  const [approvalError, setApprovalError] = useState<string | null>(null);

  if (!isOpen) return null;

  const inspectedNode =
    (selectedNodeId ? nodes.find((n) => n.id === selectedNodeId) : null) || nodes[0] || null;
  const activeMcpTrace =
    (selectedMcpTraceId ? mcpTraces.find((t) => t.id === selectedMcpTraceId) : null) ||
    mcpTraces[0] ||
    null;

  const successPct =
    stats.cumulativeSuccesses + stats.cumulativeFailures > 0
      ? Math.round((stats.cumulativeSuccesses / (stats.cumulativeSuccesses + stats.cumulativeFailures)) * 100)
      : 100;

  const filteredLogs = [...logs]
    .reverse()
    .filter((l) => {
      if (logFilter !== 'all') {
        if (logFilter === 'system' && l.type !== 'system' && l.type !== 'warn' && l.type !== 'info') return false;
        if (logFilter !== 'system' && l.type !== logFilter) return false;
      }
      if (logSearch) {
        const q = logSearch.toLowerCase();
        return (
          l.key.toLowerCase().includes(q) ||
          l.message.toLowerCase().includes(q) ||
          l.operation.toLowerCase().includes(q)
        );
      }
      return true;
    })
    .slice(0, 60);

  const latestAudit = audits[0] || null;
  const activeScript = LUA_AND_SHARD_INSPECTOR[scriptKey];

  return (
    <aside
      aria-label="Triad Console Telemetry and Operations"
      className="fixed top-14 right-0 bottom-0 w-[560px] max-w-[96vw] z-30 bg-[#0B0F17] border-l border-slate-800 flex flex-col shadow-2xl"
    >
      {/* Drawer Header & Section Tabs */}
      <div className="px-5 pt-4 pb-3 border-b border-slate-800 flex flex-col gap-3">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="font-display text-sm font-semibold text-white">
              Triad Console
            </h2>
            <p className="text-xs text-slate-400 tabular-nums mt-0.5">
              Triad Engine · {license.label} · {license.shardCount} shard(s) · {license.maxNodes} node cap
            </p>
          </div>
          <button
            onClick={onClose}
            className="p-2 rounded-lg border border-slate-800 text-slate-400 hover:text-white hover:bg-slate-800/60 transition-colors cursor-pointer"
            aria-label="Close Console Drawer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="grid grid-cols-5 gap-1 p-1 bg-[#070A0F] border border-slate-800 rounded-lg">
          {(
            [
              { id: 'analytics', label: 'Analytics' },
              { id: 'locks', label: 'Locks' },
              { id: 'audit', label: 'Audit' },
              { id: 'seked', label: 'SEKED' },
              { id: 'ingest', label: 'API & CLI' },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              onClick={() => onTabChange(t.id)}
              className={`px-1.5 py-1.5 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                activeTab === t.id
                  ? 'bg-cyan-500 text-slate-950 font-semibold'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {/* Scrollable Drawer Body */}
      <div className="flex-1 overflow-y-auto p-5 space-y-5">
        {/* TAB 1: ANALYTICS */}
        {activeTab === 'analytics' && (
          <>
            {(backendErrors?.redis || backendErrors?.core) && (
              <div className="p-3 rounded-lg bg-rose-950/35 border border-rose-800/70 text-xs space-y-1">
                <div className="font-semibold text-rose-300">Fail-Closed Dependency Alert (HTTP 503)</div>
                {backendErrors.redis && (
                  <div className="font-mono text-[11px] text-rose-200">Redis: {backendErrors.redis}</div>
                )}
                {backendErrors.core && (
                  <div className="font-mono text-[11px] text-rose-200">triad-core: {backendErrors.core}</div>
                )}
              </div>
            )}

            <div className="grid grid-cols-2 gap-3">
              <div className="p-3.5 rounded-lg bg-[#070A0F] border border-slate-800">
                <span className="text-xs text-slate-400 block">Sharded Lock Avg</span>
                <span className="font-mono text-xl font-semibold text-cyan-400 tabular-nums mt-1 block">
                  {metrics.shardedAvgLatencyMs.toFixed(2)} ms
                </span>
                <span className="text-[11px] text-emerald-400 tabular-nums">
                  vs {metrics.evalshaAvgLatencyMs.toFixed(2)} ms legacy EVALSHA
                </span>
              </div>
              <div className="p-3.5 rounded-lg bg-[#070A0F] border border-slate-800">
                <span className="text-xs text-slate-400 block">Sparse Hash Skipped</span>
                <span className="font-mono text-xl font-semibold text-emerald-400 tabular-nums mt-1 block">
                  {metrics.hashSkipPct.toFixed(2)}%
                </span>
                <span className="text-[11px] text-slate-400 tabular-nums">
                  {metrics.bandwidthReductionPct.toFixed(1)}% bandwidth saved
                </span>
              </div>
              <div className="p-3.5 rounded-lg bg-[#070A0F] border border-slate-800">
                <span className="text-xs text-slate-400 block">Acquisition Success</span>
                <span className="font-mono text-xl font-semibold text-white tabular-nums mt-1 block">
                  {successPct}%
                </span>
                <span className="text-[11px] text-slate-400 tabular-nums">
                  {stats.cumulativeSuccesses} ok · {stats.cumulativeFailures} fast-fail
                </span>
              </div>
              <div className="p-3.5 rounded-lg bg-[#070A0F] border border-slate-800">
                <span className="text-xs text-slate-400 block">24-Slot Ring Buffer</span>
                <span className="font-mono text-xl font-semibold text-amber-400 tabular-nums mt-1 block">
                  {metrics.ringBufferUsed} / {metrics.ringBufferCapacity}
                </span>
                <span className="text-[11px] text-slate-400 tabular-nums">
                  {metrics.droppedAmbientCount} ambient dropped
                </span>
              </div>
            </div>

            <div className="flex items-center justify-between border-b border-slate-800 pb-2">
              <span className="text-xs font-medium text-slate-300">Live Telemetry Streams</span>
              <div className="flex gap-1 bg-[#070A0F] p-0.5 rounded-md border border-slate-800">
                {(
                  [
                    { id: 'latency', label: 'Latency' },
                    { id: 'throughput', label: 'Throughput' },
                    { id: 'sparse', label: 'Sparse DAG' },
                  ] as const
                ).map((c) => (
                  <button
                    key={c.id}
                    onClick={() => setChartView(c.id)}
                    className={`px-2.5 py-1 text-[11px] rounded font-medium cursor-pointer ${
                      chartView === c.id ? 'bg-cyan-500 text-slate-950 font-semibold' : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    {c.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="h-[220px] w-full bg-[#070A0F] border border-slate-800 rounded-lg p-3">
              {chartView === 'latency' && (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={history} margin={{ top: 6, right: 8, left: -24, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" opacity={0.6} />
                    <XAxis dataKey="timeLabel" stroke="#64748b" fontSize={10} tickLine={false} />
                    <YAxis stroke="#64748b" fontSize={10} tickLine={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0B0F17',
                        borderColor: '#1e293b',
                        fontSize: '11px',
                        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: 10 }} />
                    <Area
                      type="monotone"
                      dataKey="evalshaLatency"
                      name="Legacy EVALSHA (ms)"
                      stroke="#f43f5e"
                      fill="#f43f5e"
                      fillOpacity={0.12}
                      strokeWidth={1.5}
                    />
                    <Area
                      type="monotone"
                      dataKey="shardedLatency"
                      name="Triad Sharded (ms)"
                      stroke="#06b6d4"
                      fill="#06b6d4"
                      fillOpacity={0.22}
                      strokeWidth={2}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              )}

              {chartView === 'throughput' && (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={history} margin={{ top: 6, right: 8, left: -24, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" opacity={0.6} />
                    <XAxis dataKey="timeLabel" stroke="#64748b" fontSize={10} tickLine={false} />
                    <YAxis stroke="#64748b" fontSize={10} tickLine={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0B0F17',
                        borderColor: '#1e293b',
                        fontSize: '11px',
                        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: 10 }} />
                    <Bar dataKey="successes" name="Acquired" stackId="a" fill="#10b981" />
                    <Bar dataKey="failures" name="Fast-Fail" stackId="a" fill="#f43f5e" />
                  </BarChart>
                </ResponsiveContainer>
              )}

              {chartView === 'sparse' && (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={history} margin={{ top: 6, right: 8, left: -24, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" opacity={0.6} />
                    <XAxis dataKey="timeLabel" stroke="#64748b" fontSize={10} tickLine={false} />
                    <YAxis domain={[75, 100]} stroke="#64748b" fontSize={10} tickLine={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0B0F17',
                        borderColor: '#1e293b',
                        fontSize: '11px',
                        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: 10 }} />
                    <Line
                      type="monotone"
                      dataKey="bandwidthReductionPct"
                      name="Bandwidth Saved (%)"
                      stroke="#22d3ee"
                      strokeWidth={2}
                      dot={false}
                    />
                    <Area
                      type="monotone"
                      dataKey="hashSkipRate"
                      name="Hashes Skipped (%)"
                      stroke="#10b981"
                      fill="#10b981"
                      fillOpacity={0.18}
                      strokeWidth={2}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              )}
            </div>

            {/* 6-DOF Kelvin-Voigt Physical Twin State Vector */}
            {inspectedNode && (
              <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-3.5 space-y-2.5">
                <div className="flex items-center justify-between">
                  <div>
                    <span className="text-xs font-medium text-slate-200">
                      Kelvin-Voigt 6-DOF Vector · {inspectedNode.label}
                    </span>
                    <span className="block font-mono text-[10px] text-slate-500">
                      m=1.25kg · γ=4.2 · k=14.0 · {inspectedNode.octreeCell}
                    </span>
                  </div>
                  <span
                    className={`font-mono text-[11px] font-semibold ${
                      inspectedNode.confidenceDecayActive
                        ? 'text-amber-400'
                        : inspectedNode.deadbandSuppressed
                          ? 'text-emerald-400'
                          : 'text-cyan-400'
                    }`}
                  >
                    {inspectedNode.confidenceDecayActive
                      ? 'DECAY LOCK'
                      : inspectedNode.deadbandSuppressed
                        ? `QUIET <=${customThresholds.deadbandMm.toFixed(1)}mm`
                        : 'TX DELTA'}
                  </span>
                </div>

                <div className="grid grid-cols-3 gap-2 font-mono text-[11px] tabular-nums">
                  <div className="p-2 rounded bg-[#0B0F17] border border-slate-800">
                    <span className="text-[10px] text-slate-500 block">p_x / v_x</span>
                    <span className="text-slate-200">{inspectedNode.pPred.x.toFixed(3)}</span>
                    <span className="text-cyan-400 block text-[10px]">
                      {inspectedNode.vel.x.toFixed(3)} m/s
                    </span>
                  </div>
                  <div className="p-2 rounded bg-[#0B0F17] border border-slate-800">
                    <span className="text-[10px] text-slate-500 block">p_y / v_y</span>
                    <span className="text-slate-200">{inspectedNode.pPred.y.toFixed(3)}</span>
                    <span className="text-cyan-400 block text-[10px]">
                      {inspectedNode.vel.y.toFixed(3)} m/s
                    </span>
                  </div>
                  <div className="p-2 rounded bg-[#0B0F17] border border-slate-800">
                    <span className="text-[10px] text-slate-500 block">p_z / v_z</span>
                    <span className="text-slate-200">{inspectedNode.pPred.z.toFixed(3)}</span>
                    <span className="text-cyan-400 block text-[10px]">
                      {inspectedNode.vel.z.toFixed(3)} m/s
                    </span>
                  </div>
                </div>

                <div className="flex items-center justify-between font-mono text-[10px] text-slate-400 pt-1 border-t border-slate-800/80 tabular-nums">
                  <span>Δp: {inspectedNode.deviationMm.toFixed(3)} mm</span>
                  <span>ΔE: {inspectedNode.kineticEnergy.toFixed(4)} J</span>
                  <span>Age: {inspectedNode.signalAgeMs} ms</span>
                  <span>Conf: {Math.round(inspectedNode.confidence * 100)}%</span>
                </div>
              </div>
            )}
            {onStepTelemetry && (
              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={onStepTelemetry}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-cyan-300 cursor-pointer"
                >
                  Step Live triad-core Telemetry
                </button>
              </div>
            )}
          </>
        )}

        {/* TAB 2: LOCKS & KERNEL */}
        {activeTab === 'locks' && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => onAcquireLock('SHARDED_TRIAD')}
                className="px-3 py-2 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400 transition-colors flex items-center gap-1.5 cursor-pointer"
              >
                <Zap className="w-3.5 h-3.5" />
                <span>Sharded SET NX PX</span>
              </button>
              <button
                onClick={() => onAcquireLock('SET_NX_PX')}
                className="px-3 py-2 rounded-lg bg-slate-800 border border-slate-700 text-amber-300 text-xs font-medium hover:bg-slate-700 transition-colors cursor-pointer"
              >
                Fast-Fail SET NX
              </button>
              <button
                onClick={() => onAcquireLock('EVALSHA')}
                className="px-3 py-2 rounded-lg bg-slate-800 border border-slate-700 text-rose-300 text-xs font-medium hover:bg-slate-700 transition-colors cursor-pointer"
              >
                Test Legacy EVALSHA
              </button>
              <button
                onClick={onResetAll}
                className="ml-auto p-2 rounded-lg border border-slate-800 text-slate-400 hover:text-rose-400 transition-colors cursor-pointer"
                title="Flush All Locks"
              >
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>

            {/* Active Leased Keyspace */}
            <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-3.5 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-200 flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 text-amber-400" />
                  Active Leased Keyspace ({Object.keys(activeLocks).length})
                </span>
                <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                  {license.shardCount} shard(s)
                </span>
              </div>

              <div className="space-y-2 max-h-[180px] overflow-y-auto pr-1">
                {Object.values(activeLocks).length === 0 ? (
                  <p className="text-xs text-slate-500 py-4 text-center">
                    All lock shards free. Acquire a lock above to observe lease TTL.
                  </p>
                ) : (
                  Object.values(activeLocks).map((lock) => {
                    const remainingMs = Math.max(0, lock.expiresAt - Date.now());
                    const pct = Math.min(100, Math.round((remainingMs / lock.durationMax) * 100));
                    return (
                      <div
                        key={lock.key}
                        className="p-2.5 rounded-md bg-[#0B0F17] border border-slate-800 flex flex-col gap-1.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[11px] text-cyan-300 truncate">
                            {lock.key}
                          </span>
                          <div className="flex items-center gap-2 shrink-0">
                            <span className="font-mono text-[11px] text-amber-400 tabular-nums">
                              {(remainingMs / 1000).toFixed(1)}s
                            </span>
                            {onRenewLock && (
                              <button
                                onClick={() => onRenewLock(lock.key, lock.clientId)}
                                className="text-slate-400 hover:text-cyan-400 cursor-pointer"
                                title="Renew lock lease (Lua PEXPIRE)"
                              >
                                <RefreshCw className="w-3.5 h-3.5" />
                              </button>
                            )}
                            <button
                              onClick={() => onForceEvictLock(lock.key)}
                              className="text-slate-500 hover:text-rose-400 cursor-pointer"
                              title="Force release lock"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </div>
                        <div className="w-full h-1 bg-slate-900 rounded-full overflow-hidden">
                          <div
                            className="h-full bg-amber-500 transition-all duration-300"
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>

            {/* Kernel Script Inspector */}
            <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-3.5 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-200 flex items-center gap-1.5">
                  <Code className="w-3.5 h-3.5 text-cyan-400" />
                  Lock Kernel Inspector
                </span>
                <div className="flex gap-1 bg-[#0B0F17] p-0.5 rounded border border-slate-800">
                  {(['sharded', 'acquire', 'release'] as const).map((k) => (
                    <button
                      key={k}
                      onClick={() => {
                        setScriptKey(k);
                        setSelectedLine(0);
                      }}
                      className={`px-2 py-0.5 text-[10px] rounded capitalize cursor-pointer ${
                        scriptKey === k ? 'bg-cyan-500 text-slate-950 font-semibold' : 'text-slate-400'
                      }`}
                    >
                      {k}
                    </button>
                  ))}
                </div>
              </div>

              <div className="font-mono text-[11px] space-y-1 bg-[#0B0F17] border border-slate-800 rounded p-2.5 overflow-x-auto">
                {activeScript.lines.map((line, i) => (
                  <button
                    key={i}
                    onClick={() => setSelectedLine(i)}
                    className={`w-full text-left flex items-center justify-between gap-3 px-2 py-1 rounded cursor-pointer ${
                      selectedLine === i
                        ? 'bg-cyan-950/60 text-cyan-200 border border-cyan-800/60'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <span className="truncate">{line.code}</span>
                    <span className="text-[10px] text-emerald-400 shrink-0 tabular-nums">{line.perf}</span>
                  </button>
                ))}
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                {activeScript.lines[selectedLine]?.desc}
              </p>
            </div>

            {/* Execution Trace Log */}
            <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-3.5 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-slate-200 flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                  Execution Trace
                </span>
                <div className="flex items-center gap-1.5">
                  <div className="relative">
                    <Search className="w-3 h-3 text-slate-500 absolute left-2 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={logSearch}
                      onChange={(e) => setLogSearch(e.target.value)}
                      placeholder="Filter key..."
                      className="bg-[#0B0F17] border border-slate-800 rounded pl-6 pr-2 py-1 text-[11px] text-slate-200 w-28 focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                  <button
                    onClick={onClearLogs}
                    className="px-2 py-1 text-[10px] border border-slate-800 rounded text-slate-400 hover:text-white cursor-pointer"
                  >
                    Clear
                  </button>
                </div>
              </div>

              <div className="flex gap-1">
                {(['all', 'success', 'failed', 'expired', 'system'] as const).map((f) => (
                  <button
                    key={f}
                    onClick={() => setLogFilter(f)}
                    className={`px-2 py-0.5 text-[10px] rounded capitalize cursor-pointer ${
                      logFilter === f ? 'bg-slate-800 text-white font-medium' : 'text-slate-500 hover:text-slate-300'
                    }`}
                  >
                    {f}
                  </button>
                ))}
              </div>

              <div className="max-h-[190px] overflow-y-auto space-y-1 font-mono text-[10px]">
                {filteredLogs.map((log) => (
                  <div
                    key={log.id}
                    className="flex items-start gap-2 py-1 border-b border-slate-800/50 tabular-nums"
                  >
                    <span className="text-slate-500 shrink-0">{log.timestamp}</span>
                    <span
                      className={`shrink-0 font-semibold ${
                        log.type === 'success'
                          ? 'text-emerald-400'
                          : log.type === 'failed'
                            ? 'text-rose-400'
                            : log.type === 'expired'
                              ? 'text-amber-400'
                              : 'text-cyan-400'
                      }`}
                    >
                      {log.operation}
                    </span>
                    {log.latency !== undefined && (
                      <span className="text-cyan-300 shrink-0">{log.latency}ms</span>
                    )}
                    <span className="text-slate-300 break-all">{log.message}</span>
                  </div>
                ))}
              </div>
            </div>
          </>
        )}

        {/* TAB 3: AUDIT & SPARSE MERKLE DAG */}
        {activeTab === 'audit' && (
          <>
            {/* ACSC ISM Dec 2026 Baseline Selector & Audit Triggers */}
            <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-3.5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-medium text-slate-200">
                  {ISM_BASELINE_LABEL}
                </span>
                <div className="flex items-center gap-1 bg-[#0B0F17] p-0.5 rounded border border-slate-800">
                  {(
                    [
                      { id: 'STANDARD', label: 'Standard' },
                      { id: 'ISM_SECRET', label: 'SECRET' },
                      { id: 'ISM_TOP_SECRET', label: 'TOP SECRET' },
                    ] as const
                  ).map((prof) => (
                    <button
                      key={prof.id}
                      onClick={() => onChangeIsmProfile(prof.id)}
                      className={`px-2 py-0.5 text-[10px] font-mono rounded cursor-pointer whitespace-nowrap shrink-0 ${
                        ismProfile === prof.id
                          ? 'bg-cyan-500 text-slate-950 font-semibold'
                          : 'text-slate-400 hover:text-white'
                      }`}
                    >
                      {prof.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  onClick={() => onRunAudit(false, false)}
                  className="px-3 py-1.5 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400 transition-colors flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>Run 3-Persona Audit</span>
                </button>
                <button
                  onClick={() => onRunAudit(true, false)}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-amber-300 text-xs font-medium hover:bg-slate-700 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  Simulate Drift Fault
                </button>
                <button
                  onClick={() => onRunAudit(false, true)}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 border border-rose-800/70 text-rose-300 text-xs font-medium hover:bg-slate-700 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  Test AI Injection Gate
                </button>
                {onVerifyAuditChain && (
                  <button
                    onClick={onVerifyAuditChain}
                    className="px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-emerald-300 text-xs font-medium hover:bg-slate-700 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                  >
                    Verify Full Chain
                  </button>
                )}
              </div>
            </div>

            {/* Real-Time D3 3-Persona Debate Consensus Flow Chart */}
            <AuditConsensusFlowD3
              audit={latestAudit}
              recentLogs={logs}
              dagRootHash={metrics.dagRootHash}
              ismProfile={ismProfile}
              deadbandMm={customThresholds.deadbandMm}
              onRunAudit={onRunAudit}
            />

            {latestAudit && (
              <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-4 space-y-3">
                <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
                  <div>
                    <span className="text-xs text-slate-400 block">
                      Consensus Verdict · {latestAudit.ismProfile || ismProfile}
                    </span>
                    <span
                      className={`font-display text-base font-semibold ${
                        latestAudit.verdict === 'APPROVED'
                          ? 'text-emerald-400'
                          : latestAudit.verdict === 'REJECTED'
                            ? 'text-rose-400'
                            : 'text-amber-400'
                      }`}
                    >
                      {latestAudit.verdict} · {latestAudit.consensusScore}%
                    </span>
                  </div>
                  <div className="text-right font-mono text-[10px] text-slate-400 tabular-nums">
                    <div>{latestAudit.targetResource}</div>
                    <div>SHA-256: {latestAudit.groundTruthSha256.slice(0, 14)}...</div>
                  </div>
                </div>

                {latestAudit.aiGuardrails && (
                  <div className="grid grid-cols-2 gap-2 text-[11px] font-mono tabular-nums bg-[#0B0F17] border border-slate-800 rounded p-2.5">
                    <div className="text-slate-400">
                      Input Boundary:{' '}
                      <span className={latestAudit.aiGuardrails.injectionDetected ? 'text-rose-400' : 'text-emerald-400'}>
                        {latestAudit.aiGuardrails.injectionDetected ? 'INJECTION BLOCKED' : 'CLEAN'}
                      </span>
                    </div>
                    <div className="text-slate-400">
                      Human Gate:{' '}
                      <span className={latestAudit.aiGuardrails.requiresHumanApproval ? 'text-amber-400' : 'text-emerald-400'}>
                        {latestAudit.humanAuthorization
                          ? latestAudit.humanAuthorization.decision
                          : latestAudit.aiGuardrails.requiresHumanApproval
                            ? 'APPROVAL REQUIRED'
                            : 'AUTO-CLEAR'}
                      </span>
                    </div>
                    <div className="text-slate-400">
                      Audit Chain:{' '}
                      <span className={auditChainValid ? 'text-emerald-400' : 'text-rose-400'}>
                        {auditChainValid ? `VERIFIED (${audits.length})` : 'TAMPER ALERT'}
                      </span>
                    </div>
                    <div className="text-slate-400">
                      Quarantined:{' '}
                      <span className={quarantinedResources.length > 0 ? 'text-amber-400' : 'text-slate-300'}>
                        {quarantinedResources.length} resource(s)
                      </span>
                    </div>
                    <div className="col-span-2 text-[10px] text-slate-500 truncate">
                      Controls: {latestAudit.aiGuardrails.ismControlsChecked.join(' · ')}
                    </div>
                  </div>
                )}

                {latestAudit.aiGuardrails?.requiresHumanApproval && !latestAudit.humanAuthorization && (
                  <div className="bg-[#0B0F17] border border-amber-700/60 rounded-md p-3 space-y-2">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-semibold text-amber-300">
                        Human-in-the-Loop Authorization Gate
                      </span>
                      {!authStatus.authenticated && (
                        <button
                          onClick={onOpenAuthModal}
                          className="text-[11px] text-cyan-400 hover:underline cursor-pointer"
                        >
                          Sign in as Operator
                        </button>
                      )}
                    </div>
                    <input
                      type="text"
                      value={approvalNote}
                      onChange={(e) => {
                        setApprovalNote(e.target.value);
                        setApprovalError(null);
                      }}
                      placeholder={
                        latestAudit.ismProfile === 'ISM_TOP_SECRET'
                          ? 'Enter operator justification (min 12 chars for TOP SECRET)...'
                          : 'Enter operator justification (min 8 chars)...'
                      }
                      className="w-full bg-[#070A0F] border border-slate-800 rounded px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                    />
                    {latestAudit.ismProfile === 'ISM_TOP_SECRET' && (
                      <input
                        type="text"
                        value={confirmResourceInput}
                        onChange={(e) => {
                          setConfirmResourceInput(e.target.value);
                          setApprovalError(null);
                        }}
                        placeholder={`Confirm resource ID (e.g. ${latestAudit.targetResource.replace(/^lock:/, '').replace(/:b\d+$/, '')})`}
                        className="w-full bg-[#070A0F] border border-slate-800 rounded px-2.5 py-1.5 font-mono text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                      />
                    )}
                    {approvalError && <p className="text-[11px] text-rose-400">{approvalError}</p>}
                    <div className="flex items-center gap-2">
                      <button
                        onClick={async () => {
                          if (!authStatus.authenticated) {
                            onOpenAuthModal();
                            return;
                          }
                          const minLen = latestAudit.ismProfile === 'ISM_TOP_SECRET' ? 12 : 8;
                          if (approvalNote.trim().length < minLen) {
                            setApprovalError(`Enter at least ${minLen} characters of justification.`);
                            return;
                          }
                          const ok = await onAuthorizeAudit(
                            latestAudit.id,
                            'APPROVE_OVERRIDE',
                            approvalNote.trim(),
                            confirmResourceInput.trim() || undefined
                          );
                          if (ok) {
                            setApprovalNote('');
                            setConfirmResourceInput('');
                          }
                        }}
                        className="px-2.5 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] font-semibold cursor-pointer"
                      >
                        Approve & Clear Quarantine
                      </button>
                      <button
                        onClick={async () => {
                          if (!authStatus.authenticated) {
                            onOpenAuthModal();
                            return;
                          }
                          const minLen = latestAudit.ismProfile === 'ISM_TOP_SECRET' ? 12 : 8;
                          if (approvalNote.trim().length < minLen) {
                            setApprovalError(`Enter at least ${minLen} characters of justification.`);
                            return;
                          }
                          const ok = await onAuthorizeAudit(
                            latestAudit.id,
                            'CONFIRM_BLOCK',
                            approvalNote.trim(),
                            confirmResourceInput.trim() || undefined
                          );
                          if (ok) {
                            setApprovalNote('');
                            setConfirmResourceInput('');
                          }
                        }}
                        className="px-2.5 py-1.5 rounded bg-rose-600 hover:bg-rose-500 text-white text-[11px] font-semibold cursor-pointer"
                      >
                        Confirm Permanent Block
                      </button>
                    </div>
                  </div>
                )}

                {latestAudit.humanAuthorization && (
                  <div className="bg-[#0B0F17] border border-emerald-800/60 rounded-md p-2.5 font-mono text-[10px] space-y-0.5 text-slate-300">
                    <div className="text-emerald-400 font-semibold">
                      Signed {latestAudit.humanAuthorization.decision} · Operator: {latestAudit.humanAuthorization.operatorId}
                    </div>
                    <div className="text-slate-400 break-all">
                      Note: {latestAudit.humanAuthorization.justification}
                    </div>
                    <div className="text-slate-500 truncate">
                      Auth SHA-256: {latestAudit.humanAuthorization.authorizationSha256}
                    </div>
                  </div>
                )}

                <div className="space-y-2.5">
                  {latestAudit.opinions.map((op) => (
                    <div
                      key={op.persona}
                      className="p-3 rounded-md bg-[#0B0F17] border border-slate-800 space-y-1"
                    >
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-semibold text-white">
                          {op.persona} <span className="text-slate-400 font-normal">· {op.role}</span>
                        </span>
                        <span
                          className={`font-mono text-[11px] font-semibold ${
                            op.stance === 'APPROVE'
                              ? 'text-emerald-400'
                              : op.stance === 'WARN'
                                ? 'text-amber-400'
                                : 'text-rose-400'
                          }`}
                        >
                          {op.stance} ({Math.round(op.confidence * 100)}%)
                        </span>
                      </div>
                      <p className="text-xs text-slate-400 leading-relaxed">{op.rationale}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Enterprise Custom Guardrail & Audit Thresholds */}
            <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-4 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-200">
                  Custom Guardrail & Audit Thresholds
                </span>
                {!license.customAuditRules ? (
                  <button
                    onClick={onOpenLicenseModal}
                    className="text-[11px] font-medium text-amber-400 hover:text-amber-300 cursor-pointer"
                  >
                    Unlock Enterprise
                  </button>
                ) : (
                  <span className="font-mono text-[10px] text-emerald-400">Enterprise Active</span>
                )}
              </div>

              <div className="space-y-2.5 text-xs">
                <div>
                  <div className="flex justify-between text-[11px] mb-1">
                    <span className="text-slate-400">Deadband Threshold</span>
                    <span className="font-mono text-cyan-400 tabular-nums">
                      {customThresholds.deadbandMm.toFixed(1)} mm
                    </span>
                  </div>
                  <input
                    type="range"
                    min={0.2}
                    max={2.5}
                    step={0.1}
                    disabled={!license.customAuditRules}
                    value={customThresholds.deadbandMm}
                    onChange={(e) =>
                      onUpdateThresholds({
                        ...customThresholds,
                        deadbandMm: parseFloat(e.target.value),
                      })
                    }
                    className="w-full accent-cyan-400 disabled:opacity-40 cursor-pointer"
                  />
                </div>

                <div>
                  <div className="flex justify-between text-[11px] mb-1">
                    <span className="text-slate-400">Drift Reset-to-Real Limit</span>
                    <span className="font-mono text-rose-400 tabular-nums">
                      {customThresholds.driftResetMm.toFixed(0)} mm
                    </span>
                  </div>
                  <input
                    type="range"
                    min={5}
                    max={30}
                    step={1}
                    disabled={!license.customAuditRules}
                    value={customThresholds.driftResetMm}
                    onChange={(e) =>
                      onUpdateThresholds({
                        ...customThresholds,
                        driftResetMm: parseFloat(e.target.value),
                      })
                    }
                    className="w-full accent-cyan-400 disabled:opacity-40 cursor-pointer"
                  />
                </div>

                <div>
                  <div className="flex justify-between text-[11px] mb-1">
                    <span className="text-slate-400">Confidence-Decay Gate</span>
                    <span className="font-mono text-amber-400 tabular-nums">
                      {customThresholds.decayGateMs} ms
                    </span>
                  </div>
                  <input
                    type="range"
                    min={150}
                    max={800}
                    step={25}
                    disabled={!license.customAuditRules}
                    value={customThresholds.decayGateMs}
                    onChange={(e) =>
                      onUpdateThresholds({
                        ...customThresholds,
                        decayGateMs: parseInt(e.target.value, 10),
                      })
                    }
                    className="w-full accent-cyan-400 disabled:opacity-40 cursor-pointer"
                  />
                </div>
              </div>
            </div>

            {/* Zero-Copy Schema Bitmask & Sparse DAG Root */}
            <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-4 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-200">Zero-Copy Schema Bitmask</span>
                <span className="font-mono text-xs text-cyan-400 tabular-nums">
                  0b{bitmask.toString(2).padStart(4, '0')}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-2">
                {[
                  { bit: 0b0001, label: 'position_x (f32)' },
                  { bit: 0b0010, label: 'position_y (f32)' },
                  { bit: 0b0100, label: 'position_z (f32)' },
                  { bit: 0b1000, label: 'velocity_vec (f32)' },
                ].map((f) => {
                  const active = (bitmask & f.bit) !== 0;
                  return (
                    <button
                      key={f.bit}
                      onClick={() => setBitmask((prev) => prev ^ f.bit)}
                      className={`px-2.5 py-1.5 rounded text-left font-mono text-[11px] border cursor-pointer ${
                        active
                          ? 'bg-cyan-950/50 border-cyan-700 text-cyan-300'
                          : 'bg-[#0B0F17] border-slate-800 text-slate-500'
                      }`}
                    >
                      {active ? '[1]' : '[0]'} {f.label}
                    </button>
                  );
                })}
              </div>
              <div className="pt-2 border-t border-slate-800 font-mono text-[11px] text-slate-400 break-all">
                Sparse Merkle DAG Root: <span className="text-emerald-400">{metrics.dagRootHash}</span>
              </div>

              <div className="max-h-[130px] overflow-y-auto divide-y divide-slate-800/60 border border-slate-800 rounded bg-[#0B0F17]">
                {nodes.slice(0, 8).map((n) => (
                  <div
                    key={n.id}
                    className="px-2.5 py-1.5 flex items-center justify-between font-mono text-[10px] tabular-nums"
                  >
                    <span className="text-slate-300">{n.id}</span>
                    <span className={n.dirty ? 'text-cyan-400' : 'text-emerald-400'}>
                      {n.dirty ? 'DIRTY' : 'CACHED'}
                    </span>
                    <span className="text-slate-400">{n.deviationMm.toFixed(2)}mm</span>
                    <span className="text-slate-500">{n.hash.slice(0, 10)}</span>
                  </div>
                ))}
              </div>
            </div>

            {/* 24-Slot Priority-Weighted Ring Buffer */}
            <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-4 space-y-2.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-200">24-Slot Priority-Weighted Buffer</span>
                <span className="font-mono text-slate-400 tabular-nums">
                  {ringBuffer.length} / 24 slots
                </span>
              </div>
              <div className="grid grid-cols-12 gap-1">
                {Array.from({ length: 24 }, (_, idx) => {
                  const slot = ringBuffer[idx];
                  return (
                    <div
                      key={idx}
                      title={
                        slot
                          ? `${slot.nodeId}: ΔE=${slot.energy} (${slot.deviationMm}mm)`
                          : `Slot ${idx + 1}: Idle`
                      }
                      className={`h-5 rounded-sm border ${
                        slot
                          ? slot.isImpulse
                            ? 'bg-cyan-500/80 border-cyan-400'
                            : 'bg-emerald-500/70 border-emerald-400'
                          : 'bg-[#0B0F17] border-slate-800'
                      }`}
                    />
                  );
                })}
              </div>
            </div>
          </>
        )}

        {/* TAB 4: SEKED UNIVERSAL GOVERNANCE KERNEL */}
        {activeTab === 'seked' && (
          <SekedKernelPanel
            activeFace={activeFace}
            liveEvaluation={sekedEvaluation}
            ruleProfile={sekedProfile}
            onChangeRuleProfile={onChangeSekedProfile}
            onSyncFromServer={onSyncFromServer}
          />
        )}

        {/* TAB 5: INGEST ROUTER & MCP */}
        {activeTab === 'ingest' && (
          <>
            <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-3.5 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-200 flex items-center gap-1.5">
                  <Database className="w-3.5 h-3.5 text-cyan-400" />
                  Data Connection Mode
                </span>
                <span className="text-[11px] font-mono text-slate-400">
                  {dataSourceMode === 'api'
                    ? apiConnectionStatus === 'connected'
                      ? 'Live triadd Connected'
                      : 'Fail-Closed / API Offline'
                    : 'Batch Import'}
                </span>
              </div>

              <div className="grid grid-cols-2 gap-1 p-1 bg-[#0B0F17] border border-slate-800 rounded-md">
                {(
                  [
                    { id: 'api', label: 'Live triadd' },
                    { id: 'pasted', label: 'JSON Import' },
                  ] as const
                ).map((m) => (
                  <button
                    key={m.id}
                    onClick={() => onDataSourceChange(m.id)}
                    className={`px-2 py-1.5 text-[11px] rounded font-medium cursor-pointer ${
                      dataSourceMode === m.id
                        ? 'bg-cyan-500 text-slate-950 font-semibold'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    {m.label}
                  </button>
                ))}
              </div>
            </div>

            {dataSourceMode === 'pasted' && (
              <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-3.5 space-y-2.5">
                <textarea
                  rows={4}
                  value={pastedText}
                  onChange={(e) => {
                    setPastedText(e.target.value);
                    setPasteError(null);
                  }}
                  placeholder='[{"key":"lock:inventory_sku_993:b2","operation":"SET NX PX","type":"success","latency":0.12}]'
                  className="w-full bg-[#0B0F17] border border-slate-800 rounded p-2.5 font-mono text-[11px] text-slate-200 focus:outline-none focus:border-cyan-500"
                />
                {pasteError && <p className="text-xs text-rose-400">{pasteError}</p>}
                <div className="flex items-center justify-between">
                  <button
                    onClick={() =>
                      setPastedText(
                        JSON.stringify(
                          [
                            { key: 'lock:payment_charge:115:b1', operation: 'SET NX PX', type: 'success', latency: 0.12, message: 'Sharded payment acquire' },
                            { key: 'lock:inventory_sku_993', operation: 'EVALSHA', type: 'success', latency: 12.8, message: 'Legacy EVALSHA contention spike' },
                            { key: 'lock:user_auth:9021:b0', operation: 'SET NX PX', type: 'failed', latency: 0.35, message: 'Fast-fail contention' },
                          ],
                          null,
                          2
                        )
                      )
                    }
                    className="text-xs text-cyan-400 hover:underline cursor-pointer"
                  >
                    Load sample log batch
                  </button>
                  <button
                    onClick={() => {
                      const err = onPasteTelemetry(pastedText);
                      setPasteError(err);
                    }}
                    className="px-3 py-1.5 bg-cyan-500 text-slate-950 rounded text-xs font-semibold cursor-pointer"
                  >
                    Map Telemetry
                  </button>
                </div>
              </div>
            )}

            {/* Interactive API & CLI Family Lifecycle Workbench */}
            <ApiCliWorkbench
              authToken={authToken}
              authStatus={authStatus}
              activeLocks={activeLocks}
              latestAudit={latestAudit}
              onOpenAuthModal={onOpenAuthModal}
              onSyncFromServer={onSyncFromServer}
            />

            {/* Edge Telemetry Routing */}
            <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-3.5 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-200">
                  Edge Routing & Filter Gates
                </span>
                <span className="font-mono text-[10px] text-cyan-400">
                  {license.shardCount} shards · {customThresholds.deadbandMm.toFixed(1)}mm
                </span>
              </div>

              <div className="grid grid-cols-2 gap-2">
                <button
                  onClick={() =>
                    onUpdateEdgeConfig({
                      ...edgeConfig,
                      deadbandFilterEnabled: !edgeConfig.deadbandFilterEnabled,
                    })
                  }
                  className={`px-2.5 py-2 rounded border text-left text-[11px] font-medium cursor-pointer ${
                    edgeConfig.deadbandFilterEnabled
                      ? 'bg-emerald-950/40 border-emerald-700 text-emerald-300'
                      : 'bg-[#0B0F17] border-slate-800 text-slate-400'
                  }`}
                >
                  {customThresholds.deadbandMm.toFixed(1)}mm Deadband:{' '}
                  {edgeConfig.deadbandFilterEnabled ? 'ON' : 'BYPASS'}
                </button>
                <button
                  onClick={() =>
                    onUpdateEdgeConfig({
                      ...edgeConfig,
                      priorityDropperEnabled: !edgeConfig.priorityDropperEnabled,
                    })
                  }
                  className={`px-2.5 py-2 rounded border text-left text-[11px] font-medium cursor-pointer ${
                    edgeConfig.priorityDropperEnabled
                      ? 'bg-cyan-950/40 border-cyan-700 text-cyan-300'
                      : 'bg-[#0B0F17] border-slate-800 text-slate-400'
                  }`}
                >
                  24-Slot Dropper: {edgeConfig.priorityDropperEnabled ? 'ACTIVE' : 'FIFO'}
                </button>
              </div>
            </div>

            {/* Live SSE Stream Inspector (/api/stream) */}
            <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-3.5 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-200 flex items-center gap-1.5">
                  <Activity className="w-3.5 h-3.5 text-emerald-400" />
                  Live SSE Stream (/api/stream)
                </span>
                <button
                  onClick={onClearStreamFrames}
                  className="text-[10px] text-slate-400 hover:text-white cursor-pointer"
                >
                  Clear
                </button>
              </div>
              <div className="max-h-[120px] overflow-y-auto space-y-1 font-mono text-[10px] bg-[#0B0F17] border border-slate-800 rounded p-2">
                {streamFrames.length === 0 ? (
                  <p className="text-slate-500 text-center py-3">
                    Awaiting SSE frames from /api/stream...
                  </p>
                ) : (
                  streamFrames.slice(0, 12).map((frame) => (
                    <div
                      key={frame.id}
                      className="flex items-start gap-2 py-0.5 border-b border-slate-800/50 tabular-nums"
                    >
                      <span className="text-slate-500 shrink-0">{frame.timestamp}</span>
                      <span className="text-cyan-400 shrink-0">{frame.eventType}</span>
                      <span className="text-slate-300 truncate">{frame.summary}</span>
                    </div>
                  ))
                )}
              </div>
            </div>

            {/* MCP JSON-RPC 2.0 Session Debugger */}
            <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-3.5 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-200">
                  MCP JSON-RPC 2.0 Session Debugger
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    disabled={!license.mcpEnabled}
                    onClick={() => onCallMcpMethod('initialize')}
                    className="px-2 py-0.5 rounded bg-[#0B0F17] border border-slate-800 text-[10px] font-mono text-slate-300 hover:border-cyan-500 disabled:opacity-40 cursor-pointer"
                  >
                    initialize
                  </button>
                  <button
                    disabled={!license.mcpEnabled}
                    onClick={() => onCallMcpMethod('tools/list')}
                    className="px-2 py-0.5 rounded bg-[#0B0F17] border border-slate-800 text-[10px] font-mono text-cyan-300 hover:border-cyan-500 disabled:opacity-40 cursor-pointer"
                  >
                    tools/list
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2">
                {[
                  {
                    name: 'triad_read_telemetry',
                    label: 'Read Telemetry',
                    args: {},
                  },
                  {
                    name: 'triad_acquire_lock',
                    label: 'Acquire Sharded Lock',
                    args: { resource_id: 'inventory_sku_993', ttl_ms: 500, shards: license.shardCount },
                  },
                  {
                    name: 'triad_audit_transaction',
                    label: 'Audit Transaction',
                    args: { resource_id: 'lock:inventory_sku_993:b2' },
                  },
                  {
                    name: 'triad_get_dag_root',
                    label: 'Get DAG Root',
                    args: {},
                  },
                  {
                    name: 'triad_eval_seked',
                    label: 'Evaluate SEKED Vector',
                    args: { face: activeFace, profile: sekedProfile },
                  },
                ].map((tool) => (
                  <button
                    key={tool.name}
                    disabled={!license.mcpEnabled}
                    onClick={() => onCallMcpTool(tool.name, tool.args)}
                    className={`px-2.5 py-2 rounded border text-left text-xs transition-colors ${
                      license.mcpEnabled
                        ? 'bg-[#0B0F17] border-slate-800 hover:border-cyan-500 text-slate-200 cursor-pointer'
                        : 'bg-[#0B0F17] border-slate-800/50 text-slate-600 cursor-not-allowed'
                    }`}
                  >
                    <div className="font-mono text-[10px] text-cyan-400">{tool.name}</div>
                    <div className="text-[11px] mt-0.5">{tool.label}</div>
                  </button>
                ))}
              </div>

              {mcpTraces.length > 0 && (
                <div className="space-y-2">
                  <div className="flex gap-1 overflow-x-auto pb-1">
                    {mcpTraces.slice(0, 6).map((tr) => (
                      <button
                        key={tr.id}
                        onClick={() => setSelectedMcpTraceId(tr.id)}
                        className={`px-2 py-1 rounded font-mono text-[10px] whitespace-nowrap shrink-0 border cursor-pointer ${
                          activeMcpTrace?.id === tr.id
                            ? 'bg-cyan-950/60 border-cyan-600 text-cyan-300'
                            : 'bg-[#0B0F17] border-slate-800 text-slate-400'
                        }`}
                      >
                        {tr.toolName} ({tr.executionMs}ms)
                      </button>
                    ))}
                  </div>
                  {activeMcpTrace && (
                    <div className="bg-[#0B0F17] border border-slate-800 rounded p-2.5 space-y-1.5">
                      <div className="flex items-center justify-between font-mono text-[10px]">
                        <span className="text-cyan-400">{activeMcpTrace.toolName}</span>
                        <span className="text-emerald-400 tabular-nums">
                          {activeMcpTrace.timestamp} · {activeMcpTrace.executionMs}ms
                        </span>
                      </div>
                      <pre className="font-mono text-[10px] text-slate-300 max-h-36 overflow-y-auto whitespace-pre-wrap">
                        {activeMcpTrace.responsePayload}
                      </pre>
                    </div>
                  )}
                </div>
              )}
            </div>
          </>
        )}
      </div>
    </aside>
  );
};
