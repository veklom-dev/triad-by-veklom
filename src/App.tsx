import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Lock,
  PanelRightOpen,
  Pause,
  Play,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  TriadViewport3D,
  type CameraPreset,
  type SceneInspectionTarget,
} from './components/TriadViewport3D';
import { WorkstationDrawer, type DrawerTab } from './components/WorkstationDrawer';
import { LicenseModal } from './components/LicenseModal';
import { OperatorAuthModal } from './components/OperatorAuthModal';
import { TriadLanding } from './components/TriadLanding';
import { VeklomMark } from './components/VeklomMark';
import {
  buildTelemetryStepInputs,
  createEmptyMetricsSnapshot,
} from './engine/triadCore';
import {
  deriveSekedPrimitivesFromTelemetry,
  evaluateSekedState,
} from './engine/sekedKernel';
import {
  createCloudEdgeTriadState,
  isLocalTriadBackend,
} from './lib/edgeBridge';
import type {
  ActiveLock,
  AuditRecord,
  AuditVerifyChainReport,
  CustomAuditThresholds,
  EdgeRoutingConfig,
  IsmBaselineProfile,
  LicenseState,
  LicenseStatus,
  LogEntry,
  McpTraceEntry,
  OnboardingPreflightStatus,
  OperatorAuthStatus,
  ProductFace,
  RingBufferSlot,
  SekedRuleProfile,
  SimulationTick,
  SpatialNodeState,
  StreamEventFrame,
  TelemetryStepResponse,
  TriadMetricsSnapshot,
} from './types/triad';

const FACE_META: Array<{
  id: ProductFace;
  navLabel: string;
  fullTitle: string;
  defaultTab: DrawerTab;
}> = [
  { id: 'swarm', navLabel: 'Triad Robotics', fullTitle: 'Triad Robotics', defaultTab: 'analytics' },
  { id: 'fintech', navLabel: 'Triad Concurrency', fullTitle: 'Triad Concurrency', defaultTab: 'locks' },
  { id: 'spatial', navLabel: 'Triad Spatial', fullTitle: 'Triad Spatial', defaultTab: 'analytics' },
  { id: 'audit', navLabel: 'Triad Audit', fullTitle: 'Triad Audit', defaultTab: 'audit' },
  { id: 'ingest', navLabel: 'Triad Ingest', fullTitle: 'Triad Ingest', defaultTab: 'ingest' },
];

const KEYSPACE_POOL = [
  'payment_charge:115',
  'inventory_sku_993',
  'user_auth:9021',
  'order_checkout:583',
  'db_backup_worker',
  'stripe_webhook_771',
];

const UNPROVISIONED_LICENSE: LicenseState = {
  tier: 'unprovisioned',
  licenseKey: 'UNPROVISIONED',
  label: 'Unprovisioned (Activation Required)',
  unlockedFaces: [],
  maxNodes: 0,
  shardCount: 1,
  mcpEnabled: false,
  customAuditRules: false,
};

function makeTimestamp(): string {
  return new Date().toLocaleTimeString([], {
    hour12: false,
    fractionalSecondDigits: 3,
  } as Intl.DateTimeFormatOptions);
}

function readInitialFaceFromUrl(): ProductFace {
  if (typeof window === 'undefined') return 'swarm';
  const param = new URLSearchParams(window.location.search).get('face');
  const valid = FACE_META.some((f) => f.id === param);
  return valid ? (param as ProductFace) : 'swarm';
}

function normalizeServerNodes(rawNodes: unknown): SpatialNodeState[] | null {
  if (!Array.isArray(rawNodes)) return null;
  return rawNodes
    .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
    .map((n, idx) => {
      const id = typeof n.id === 'string' ? n.id : `node-${String(idx + 1).padStart(2, '0')}`;
      const pRealRaw = n.pReal;
      const pPredRaw = n.pPred;
      const velRaw = n.vel;
      const toVec3 = (v: unknown, fallback = { x: 0, y: 0.85, z: 0 }) => {
        if (Array.isArray(v) && v.length >= 3) {
          return {
            x: Number(v[0]) || 0,
            y: Number(v[1]) || 0,
            z: Number(v[2]) || 0,
          };
        }
        if (v && typeof v === 'object') {
          const obj = v as Record<string, unknown>;
          return {
            x: Number(obj.x) || 0,
            y: Number(obj.y) || 0,
            z: Number(obj.z) || 0,
          };
        }
        return fallback;
      };
      const pReal = toVec3(pRealRaw);
      const pPred = toVec3(pPredRaw, pReal);
      const vel = toVec3(velRaw, { x: 0, y: 0, z: 0 });
      const deviationMm = Number(n.deviationMm) || 0;
      const driftMm = Number(n.driftMm ?? n.deviationMm) || 0;
      const octX = pPred.x >= 0 ? '1' : '0';
      const octY = pPred.y >= 1.2 ? '1' : '0';
      const octZ = pPred.z >= 0 ? '1' : '0';
      return {
        id,
        label: typeof n.label === 'string' ? n.label : id,
        sector: typeof n.sector === 'string' ? n.sector : `Octree-${octX}${octY}${octZ}`,
        pReal,
        pPred,
        vel,
        deviationMm,
        driftMm,
        kineticEnergy: Number(n.kineticEnergy) || 0,
        signalAgeMs: Number(n.signalAgeMs) || 0,
        deadbandSuppressed: Boolean(n.deadbandSuppressed),
        resetToRealTriggered: Boolean(n.resetToRealTriggered),
        confidenceDecayActive: Boolean(n.confidenceDecayActive),
        confidence: typeof n.confidence === 'number' ? n.confidence : 1.0,
        dirty: typeof n.dirty === 'boolean' ? n.dirty : !Boolean(n.deadbandSuppressed),
        hash: typeof n.hash === 'string' ? n.hash : '',
        octreeCell: typeof n.octreeCell === 'string' ? n.octreeCell : `OCT-${octX}${octY}${octZ}`,
        lastTxMs: Number(n.lastTxMs) || Date.now(),
      };
    });
}

function licenseStatusToState(status: LicenseStatus): LicenseState {
  return {
    tier: status.tier,
    licenseKey: status.tokenId || (status.provisioned ? status.tier.toUpperCase() : 'UNPROVISIONED'),
    label: status.label,
    unlockedFaces: status.unlockedFaces,
    maxNodes: status.maxNodes,
    shardCount: status.shardCount,
    mcpEnabled: status.mcpEnabled,
    customAuditRules: status.customAuditRules,
    tokenId: status.tokenId,
    issuedAt: status.issuedAt,
    expiresAt: status.expiresAt,
    issuer: status.issuer,
  };
}

export default function App() {
  // Modular Face, Operator Session & Server-Queried License State (token held strictly in React memory)
  const [showLanding, setShowLanding] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    if (window.location.pathname === '/landing') return true;
    const h = window.location.hostname;
    return h !== '127.0.0.1' && h !== 'localhost' && !window.location.search.includes('face=');
  });
  const [activeFace, setActiveFace] = useState<ProductFace>(readInitialFaceFromUrl);
  const [license, setLicense] = useState<LicenseState>(UNPROVISIONED_LICENSE);
  const [licenseModalOpen, setLicenseModalOpen] = useState(false);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [authStatus, setAuthStatus] = useState<OperatorAuthStatus>({
    configured: false,
    envManaged: false,
    authenticated: false,
    operatorId: null,
  });

  // Viewport & Dock Controls
  const [isRunning, setIsRunning] = useState(true);
  const [contentionLevel, setContentionLevel] = useState<'low' | 'medium' | 'high' | 'extreme'>('medium');
  const [dockCollapsed, setDockCollapsed] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerTab, setDrawerTab] = useState<DrawerTab>('analytics');
  const [cameraPreset, setCameraPreset] = useState<CameraPreset>('overview');
  const [cameraNonce, setCameraNonce] = useState(0);
  const [inspectedTarget, setInspectedTarget] = useState<SceneInspectionTarget | null>(null);

  // Triad Physics & Guardrail Toggles (sent explicitly to triad-core via POST /api/telemetry/step)
  const [blackoutActive, setBlackoutActive] = useState(false);
  const [impulseStormActive, setImpulseStormActive] = useState(false);
  const [octreeQueryActive, setOctreeQueryActive] = useState(false);
  const [customThresholds, setCustomThresholds] = useState<CustomAuditThresholds>({
    deadbandMm: 0.8,
    driftResetMm: 15,
    decayGateMs: 400,
    quorumRequired: 2,
  });
  const [edgeConfig, setEdgeConfig] = useState<EdgeRoutingConfig>({
    deadbandFilterEnabled: true,
    priorityDropperEnabled: true,
    mcpPort: 8080,
  });
  const [ismProfile, setIsmProfile] = useState<IsmBaselineProfile>('ISM_SECRET');
  const [sekedProfile, setSekedProfile] = useState<SekedRuleProfile>('triad_runtime');

  // Core Physics & Merkle DAG State (populated strictly from live backend /api/logs, /api/stream, /api/telemetry/step)
  const [nodes, setNodes] = useState<SpatialNodeState[]>([]);
  const [ringBuffer, setRingBuffer] = useState<RingBufferSlot[]>([]);
  const [metrics, setMetrics] = useState<TriadMetricsSnapshot>(() => createEmptyMetricsSnapshot());

  // Telemetry, Locks, Audits, SSE & MCP State (Zero simulated mode)
  const [dataSourceMode, setDataSourceMode] = useState<'api' | 'pasted'>('api');
  const [apiConnectionStatus, setApiConnectionStatus] = useState<'connecting' | 'connected' | 'error'>('connecting');
  const [backendErrors, setBackendErrors] = useState<{ redis: string | null; core: string | null }>({
    redis: null,
    core: null,
  });
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [history, setHistory] = useState<SimulationTick[]>([]);
  const [activeLocks, setActiveLocks] = useState<Record<string, ActiveLock>>({});
  const [audits, setAudits] = useState<AuditRecord[]>([]);
  const [auditChainValid, setAuditChainValid] = useState(true);
  const [quarantinedResources, setQuarantinedResources] = useState<string[]>([]);
  const [mcpTraces, setMcpTraces] = useState<McpTraceEntry[]>([]);
  const [streamFrames, setStreamFrames] = useState<StreamEventFrame[]>([]);
  const [stats, setStats] = useState({
    cumulativeAcquires: 0,
    cumulativeSuccesses: 0,
    cumulativeFailures: 0,
    cumulativeExpirations: 0,
  });

  const nodesRef = useRef(nodes);
  nodesRef.current = nodes;
  const resourceCursorRef = useRef(0);
  const rpcSeqRef = useRef(100);

  // Sync URL ?face=, document.title, canonical URL, OpenGraph, and dynamic BreadcrumbList JSON-LD
  useEffect(() => {
    const faceMeta = FACE_META.find((f) => f.id === activeFace) || FACE_META[0];
    document.title = `${faceMeta.fullTitle} — Triad Engine | Triad by Veklom`;

    if (typeof window !== 'undefined') {
      const nextUrl = new URL(window.location.href);
      nextUrl.searchParams.set('face', activeFace);
      window.history.replaceState(null, '', `${nextUrl.pathname}${nextUrl.search}`);

      const canonicalUrl = `${window.location.origin}${window.location.pathname}?face=${activeFace}`;
      let canonicalLink = document.querySelector<HTMLLinkElement>('link[rel="canonical"]');
      if (!canonicalLink) {
        canonicalLink = document.createElement('link');
        canonicalLink.rel = 'canonical';
        document.head.appendChild(canonicalLink);
      }
      canonicalLink.href = canonicalUrl;

      let ogUrl = document.querySelector<HTMLMetaElement>('meta[property="og:url"]');
      if (!ogUrl) {
        ogUrl = document.createElement('meta');
        ogUrl.setAttribute('property', 'og:url');
        document.head.appendChild(ogUrl);
      }
      ogUrl.content = canonicalUrl;

      let jsonLdEl = document.getElementById('triad-dynamic-jsonld') as HTMLScriptElement | null;
      if (!jsonLdEl) {
        jsonLdEl = document.createElement('script');
        jsonLdEl.id = 'triad-dynamic-jsonld';
        jsonLdEl.type = 'application/ld+json';
        document.head.appendChild(jsonLdEl);
      }
      jsonLdEl.textContent = JSON.stringify({
        '@context': 'https://schema.org',
        '@graph': [
          {
            '@type': 'WebPage',
            name: `${faceMeta.fullTitle} — Triad Engine`,
            url: canonicalUrl,
          },
          {
            '@type': 'BreadcrumbList',
            itemListElement: [
              {
                '@type': 'ListItem',
                position: 1,
                name: 'Triad by Veklom',
                item: `${window.location.origin}/`,
              },
              {
                '@type': 'ListItem',
                position: 2,
                name: 'Triad Engine',
                item: `${window.location.origin}/?face=swarm`,
              },
              {
                '@type': 'ListItem',
                position: 3,
                name: faceMeta.fullTitle,
                item: canonicalUrl,
              },
            ],
          },
        ],
      });
    }
  }, [activeFace]);

  // Keyboard shortcut 'H' for Zen / Cinema collapse
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (
        e.key.toLowerCase() === 'h' &&
        document.activeElement?.tagName !== 'INPUT' &&
        document.activeElement?.tagName !== 'TEXTAREA'
      ) {
        setDockCollapsed((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const refreshPreflight = useCallback(async () => {
    try {
      const res = await fetch('/api/onboard/preflight');
      const data = (await res.json()) as OnboardingPreflightStatus;
      if (data && typeof data === 'object' && 'redis' in data && 'coreEngine' in data) {
        setBackendErrors({
          redis: data.redis.ready ? null : data.redis.error || 'Redis backend unavailable (fail-closed 503).',
          core: data.coreEngine.ready ? null : data.coreEngine.error || 'triad-core IPC unavailable (fail-closed 503).',
        });
      }
    } catch {
      // ignore if daemon unreachable
    }
  }, []);

  const refreshLicenseStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/license/status');
      if (!res.ok) return;
      const data = (await res.json()) as LicenseStatus;
      if (data && typeof data.tier === 'string') {
        setLicense(licenseStatusToState(data));
      }
    } catch {
      // keep unprovisioned default on failure
    }
  }, []);

  const syncFromServer = useCallback(async () => {
    try {
      const res = await fetch('/api/logs');
      if (res.status === 503) {
        const errData = await res.json().catch(() => ({}));
        setApiConnectionStatus('error');
        if (errData.code === 'REDIS_UNAVAILABLE') {
          setBackendErrors((prev) => ({ ...prev, redis: errData.error || 'Redis unavailable (503).' }));
        } else if (errData.code === 'CORE_UNAVAILABLE') {
          setBackendErrors((prev) => ({ ...prev, core: errData.error || 'triad-core unavailable (503).' }));
        }
        return;
      }
      if (!res.ok) {
        setApiConnectionStatus('error');
        return;
      }
      const data = await res.json();
      if (data.logs) setLogs(data.logs);
      if (data.history) setHistory(data.history);
      if (data.activeLocks) setActiveLocks(data.activeLocks);
      if (data.audits) setAudits(data.audits);
      if (typeof data.auditChainValid === 'boolean') setAuditChainValid(data.auditChainValid);
      if (Array.isArray(data.quarantinedResources)) setQuarantinedResources(data.quarantinedResources);
      if (data.serverLicense) setLicense(data.serverLicense);
      if (data.mcpTraces) setMcpTraces(data.mcpTraces);
      if (data.stats) setStats(data.stats);

      const parsedNodes = normalizeServerNodes(data.nodes ?? data.nodeSnapshots);
      if (parsedNodes) setNodes(parsedNodes);
      if (Array.isArray(data.ringBuffer)) setRingBuffer(data.ringBuffer);
      if (data.metrics && typeof data.metrics === 'object') {
        setMetrics(data.metrics as TriadMetricsSnapshot);
      } else if (typeof data.dagRootHash === 'string') {
        setMetrics((prev) => ({ ...prev, dagRootHash: data.dagRootHash }));
      }
      setApiConnectionStatus('connected');
    } catch {
      setApiConnectionStatus('error');
    }
  }, []);

  // Initial auth, license, preflight & live state hydration from backend (local) or Cloud Edge
  useEffect(() => {
    if (!isLocalTriadBackend()) {
      const edgeState = createCloudEdgeTriadState();
      setNodes(edgeState.nodes);
      setMetrics(edgeState.metrics);
      setApiConnectionStatus('connected');
      return;
    }
    fetch('/api/auth/status')
      .then((r) => r.json())
      .then((st: OperatorAuthStatus) => setAuthStatus(st))
      .catch(() => {});

    refreshLicenseStatus();
    refreshPreflight();
    syncFromServer();
  }, [refreshLicenseStatus, refreshPreflight, syncFromServer]);

  // Poll backend when Live triadd Engine mode is active (respects Freeze View snapshot hold)
  useEffect(() => {
    if (!isLocalTriadBackend() || dataSourceMode !== 'api') return;
    let mounted = true;
    const poll = async () => {
      if (!isRunning || !mounted) return;
      await syncFromServer();
    };
    const id = setInterval(poll, 1500);
    return () => {
      mounted = false;
      clearInterval(id);
    };
  }, [dataSourceMode, isRunning, syncFromServer]);

  // Live Server-Sent Events (/api/stream) subscription (respects Freeze View snapshot hold)
  useEffect(() => {
    if (!isLocalTriadBackend()) return;
    if (activeFace !== 'ingest' && dataSourceMode !== 'api' && !drawerOpen) return;
    const es = new EventSource('/api/stream');
    const handleEvent = (ev: MessageEvent) => {
      if (!isRunning) return;
      try {
        const frame = JSON.parse(ev.data) as StreamEventFrame;
        setStreamFrames((prev) => [frame, ...prev].slice(0, 24));
        if (frame.dagRootHash) {
          setMetrics((prev) => ({ ...prev, dagRootHash: frame.dagRootHash }));
        }
        const payload = frame.payload || {};
        const frameNodes = normalizeServerNodes(payload.nodes);
        if (frameNodes) {
          setNodes(frameNodes);
        }
        if (Array.isArray(payload.ringBuffer)) {
          setRingBuffer(payload.ringBuffer as RingBufferSlot[]);
        }
        if (payload.metrics && typeof payload.metrics === 'object') {
          setMetrics(payload.metrics as TriadMetricsSnapshot);
        }
      } catch {
        // ignore malformed SSE frame
      }
    };
    es.addEventListener('triad_frame', handleEvent);
    es.addEventListener('lock_event', handleEvent);
    es.addEventListener('audit_event', handleEvent);
    es.addEventListener('mcp_event', handleEvent);
    return () => {
      es.close();
    };
  }, [activeFace, dataSourceMode, drawerOpen, isRunning]);

  // --- OPERATIONAL HANDLERS (Authenticated + Fail-Closed) ---
  const handleSelectFace = (face: ProductFace) => {
    if (license.tier !== 'unprovisioned' && !license.unlockedFaces.includes(face)) {
      setLicenseModalOpen(true);
      return;
    }
    setActiveFace(face);
    const meta = FACE_META.find((f) => f.id === face);
    if (meta) setDrawerTab(meta.defaultTab);
    if (face === 'audit') {
      setDrawerOpen(true);
    }
    setInspectedTarget(null);
  };

  const handleTelemetryStep = useCallback(
    async (overrides: { driftNodeId?: string | null; signalAgeMs?: number; impulseAll?: boolean } = {}) => {
      if (!authToken) {
        setAuthModalOpen(true);
        return;
      }
      const stepInputs = buildTelemetryStepInputs(nodesRef.current, {
        count: 12,
        driftNodeId: overrides.driftNodeId ?? null,
        signalAgeMs: overrides.signalAgeMs ?? (blackoutActive ? customThresholds.decayGateMs + 100 : 12),
        impulseAll: overrides.impulseAll ?? impulseStormActive,
      });

      try {
        const res = await fetch('/api/telemetry/step', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${authToken}`,
          },
          body: JSON.stringify({
            nodes: stepInputs,
            dtSec: 0.05,
            deadbandEnabled: edgeConfig.deadbandFilterEnabled,
            priorityDropperEnabled: edgeConfig.priorityDropperEnabled,
            deadbandMm: customThresholds.deadbandMm,
            driftResetMm: customThresholds.driftResetMm,
            decayGateMs: customThresholds.decayGateMs,
          }),
        });
        if (res.status === 401) {
          setAuthModalOpen(true);
          return;
        }
        const data = await res.json();
        if (res.status === 503) {
          setBackendErrors((prev) => ({
            ...prev,
            core: data.error || 'triad-core IPC engine unavailable (503).',
          }));
          setLogs((prev) => [
            ...prev,
            {
              id: `core-503-${Date.now()}`,
              timestamp: makeTimestamp(),
              type: 'warn',
              operation: 'CORE-503',
              key: 'triad-core',
              message: data.error || 'Telemetry step failed closed: triad-core unavailable.',
            },
          ]);
          return;
        }
        if (!res.ok) return;
        const stepResp = data as TelemetryStepResponse;
        setBackendErrors((prev) => ({ ...prev, core: null }));
        if (Array.isArray(stepResp.nodes)) setNodes(stepResp.nodes);
        if (Array.isArray(stepResp.ringBuffer)) setRingBuffer(stepResp.ringBuffer);
        if (stepResp.metrics) setMetrics(stepResp.metrics);
      } catch (err) {
        console.error('Telemetry step failed:', err);
      }
    },
    [authToken, blackoutActive, customThresholds, edgeConfig, impulseStormActive]
  );

  const handleAcquireLock = useCallback(
    async (strategy: 'SHARDED_TRIAD' | 'SET_NX_PX' | 'EVALSHA') => {
      if (!authToken) {
        setAuthModalOpen(true);
        return;
      }
      const resourceId = KEYSPACE_POOL[resourceCursorRef.current % KEYSPACE_POOL.length];
      resourceCursorRef.current += 1;

      try {
        const res = await fetch('/api/locks/acquire', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${authToken}`,
          },
          body: JSON.stringify({
            resourceId,
            strategy,
            shardCount: license.shardCount,
            ttlMs: 12000,
          }),
        });
        if (res.status === 401) {
          setAuthModalOpen(true);
          return;
        }
        const data = await res.json();
        if (res.status === 503) {
          setBackendErrors((prev) => ({
            ...prev,
            redis: data.error || 'Redis lock backend unavailable (503).',
          }));
          setLogs((prev) => [
            ...prev,
            {
              id: `redis-503-${Date.now()}`,
              timestamp: makeTimestamp(),
              type: 'warn',
              operation: 'REDIS-503',
              key: `lock:${resourceId}`,
              message: data.error || 'Lock acquisition failed closed: Redis unavailable.',
            },
          ]);
          return;
        }
        setBackendErrors((prev) => ({ ...prev, redis: null }));
        if (res.status === 423) {
          setLogs((prev) => [
            ...prev,
            {
              id: `quarantine-block-${Date.now()}`,
              timestamp: makeTimestamp(),
              type: 'warn',
              operation: 'QUARANTINE',
              key: `lock:${resourceId}`,
              message: data.error || `Resource '${resourceId}' blocked by quarantine gate.`,
            },
          ]);
          return;
        }
        if (data.log) {
          setLogs((prev) => [...prev, data.log].slice(-120));
        }
        if (data.acquired && data.lock) {
          setActiveLocks((prev) => ({ ...prev, [data.lock.key]: data.lock }));
          setStats((prev) => ({
            ...prev,
            cumulativeAcquires: prev.cumulativeAcquires + 1,
            cumulativeSuccesses: prev.cumulativeSuccesses + 1,
          }));
        } else {
          setStats((prev) => ({
            ...prev,
            cumulativeAcquires: prev.cumulativeAcquires + 1,
            cumulativeFailures: prev.cumulativeFailures + 1,
          }));
        }
      } catch (err) {
        console.error('Lock acquisition failed:', err);
      }
    },
    [authToken, license.shardCount]
  );

  const handleRenewLock = async (key: string, clientId: string) => {
    if (!authToken) {
      setAuthModalOpen(true);
      return;
    }
    try {
      const res = await fetch('/api/locks/renew', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({ key, clientId, ttlMs: 12000 }),
      });
      if (res.status === 401) {
        setAuthModalOpen(true);
        return;
      }
      if (res.ok) {
        await syncFromServer();
      }
    } catch {
      // ignore
    }
  };

  const handleForceEvictLock = async (key: string) => {
    if (!authToken) {
      setAuthModalOpen(true);
      return;
    }
    const ownerClientId = activeLocks[key]?.clientId;
    try {
      const headers: Record<string, string> = {
        Authorization: `Bearer ${authToken}`,
      };
      if (ownerClientId) headers['X-Lock-Owner'] = ownerClientId;
      const res = await fetch(`/api/logs/lock/${encodeURIComponent(key)}`, {
        method: 'DELETE',
        headers,
      });
      if (res.status === 401) {
        setAuthModalOpen(true);
        return;
      }
      if (!res.ok) return;
    } catch {
      return;
    }
    setActiveLocks((prev) => {
      const next = { ...prev };
      delete next[key];
      return next;
    });
    setLogs((prev) => [
      ...prev,
      {
        id: `evict-${Date.now()}`,
        timestamp: makeTimestamp(),
        type: 'expired',
        operation: 'DEL',
        key,
        message: `Force released lock ${key}.`,
      },
    ]);
  };

  const handleResetAll = async () => {
    if (!authToken) {
      setAuthModalOpen(true);
      return;
    }
    try {
      const res = await fetch('/api/logs', {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${authToken}` },
      });
      if (res.status === 401) {
        setAuthModalOpen(true);
        return;
      }
      if (!res.ok) return;
    } catch {
      return;
    }
    setActiveLocks({});
    setHistory([]);
    setStats({
      cumulativeAcquires: 0,
      cumulativeSuccesses: 0,
      cumulativeFailures: 0,
      cumulativeExpirations: 0,
    });
    setLogs([
      {
        id: `flush-${Date.now()}`,
        timestamp: makeTimestamp(),
        type: 'system',
        operation: 'FLUSHALL',
        key: 'global',
        message: 'Transient telemetry buffer flushed; immutable SHA-256 audit chain preserved.',
      },
    ]);
  };

  const handleRunAudit = async (forceAnomaly: boolean, simulateInjection = false) => {
    if (!authToken) {
      setAuthModalOpen(true);
      return;
    }
    try {
      const res = await fetch('/api/audit', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({
          targetResource: 'lock:inventory_sku_993:b2',
          forceAnomaly,
          simulateInjection,
          ismProfile,
          thresholds: customThresholds,
        }),
      });
      if (res.status === 401) {
        setAuthModalOpen(true);
        return;
      }
      if (!res.ok) return;
      const record: AuditRecord = await res.json();
      setAudits((prev) => [record, ...prev].slice(0, 20));
      // SEC-01 invariant: quarantine is only added on QUARANTINED/REJECTED; never auto-cleared on APPROVED
      if (record.verdict === 'QUARANTINED' || record.verdict === 'REJECTED') {
        setQuarantinedResources((prev) =>
          Array.from(new Set([...prev, 'inventory_sku_993']))
        );
      }
      setLogs((prev) => [
        ...prev,
        {
          id: `audit-${Date.now()}`,
          timestamp: makeTimestamp(),
          type: record.verdict === 'APPROVED' ? 'info' : 'warn',
          operation: 'AUDIT-3P',
          key: record.targetResource,
          latency: record.opinions[0]?.latencyBudgetMs,
          message: `3-Persona Audit ${record.verdict} (${record.consensusScore}%) [${record.ismProfile || ismProfile}].`,
        },
      ]);
    } catch (err) {
      console.error('Audit failed:', err);
    }
  };

  const handleVerifyAuditChain = async () => {
    try {
      const res = await fetch('/api/audit/verify-chain');
      if (!res.ok) return;
      const report = (await res.json()) as AuditVerifyChainReport;
      setAuditChainValid(report.valid);
      setLogs((prev) => [
        ...prev,
        {
          id: `verify-chain-${Date.now()}`,
          timestamp: makeTimestamp(),
          type: report.valid ? 'system' : 'warn',
          operation: 'CHAIN-VERIFY',
          key: 'audit_ledger',
          message: report.valid
            ? `Full SQLite audit chain verified (${report.totalChecked} rows, head ${report.headHash.slice(0, 12)}...).`
            : `Audit chain tamper alert at seq=${report.firstBrokenSeq}: ${report.reason}`,
        },
      ]);
    } catch {
      // ignore
    }
  };

  const handleAuthorizeAudit = async (
    auditId: string,
    decision: 'APPROVE_OVERRIDE' | 'CONFIRM_BLOCK',
    justification: string,
    confirmResourceId?: string
  ): Promise<boolean> => {
    if (!authToken) {
      setAuthModalOpen(true);
      return false;
    }
    try {
      const res = await fetch(`/api/audit/${encodeURIComponent(auditId)}/authorize`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({
          decision,
          justification,
          ...(confirmResourceId ? { confirmResourceId } : {}),
        }),
      });
      if (res.status === 401) {
        setAuthModalOpen(true);
        return false;
      }
      if (!res.ok) return false;
      const data = await res.json();
      if (data.audit) {
        setAudits((prev) => prev.map((a) => (a.id === data.audit.id ? data.audit : a)));
      }
      if (Array.isArray(data.quarantinedResources)) {
        setQuarantinedResources(data.quarantinedResources);
      }
      if (typeof data.auditChainValid === 'boolean') {
        setAuditChainValid(data.auditChainValid);
      }
      return true;
    } catch {
      return false;
    }
  };

  const handleCallMcpMethod = async (method: 'initialize' | 'tools/list') => {
    const start = performance.now();
    rpcSeqRef.current += 1;
    const rpcReq = {
      jsonrpc: '2.0',
      method,
      params: {},
      id: rpcSeqRef.current,
    };
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (authToken) headers.Authorization = `Bearer ${authToken}`;
      const res = await fetch('/api/mcp', {
        method: 'POST',
        headers,
        body: JSON.stringify(rpcReq),
      });
      const rpcRes = await res.json();
      const elapsed = parseFloat((performance.now() - start).toFixed(2));
      setMcpTraces((prev) =>
        [
          {
            id: `mcp-${Date.now()}`,
            timestamp: makeTimestamp(),
            toolName: method,
            requestPayload: JSON.stringify(rpcReq, null, 2),
            responsePayload: JSON.stringify(rpcRes, null, 2),
            executionMs: elapsed,
            status: rpcRes.error ? ('error' as const) : ('ok' as const),
          },
          ...prev,
        ].slice(0, 20)
      );
    } catch (err) {
      console.error('MCP method failed:', err);
    }
  };

  const handleCallMcpTool = async (toolName: string, args: Record<string, unknown>) => {
    const isMutating = toolName === 'triad_acquire_lock' || toolName === 'triad_audit_transaction';
    if (isMutating && !authToken) {
      setAuthModalOpen(true);
      return;
    }

    const start = performance.now();
    rpcSeqRef.current += 1;
    const rpcReq = {
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: toolName, arguments: args },
      id: rpcSeqRef.current,
    };
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (authToken) headers.Authorization = `Bearer ${authToken}`;
      const res = await fetch('/api/mcp', {
        method: 'POST',
        headers,
        body: JSON.stringify(rpcReq),
      });
      const rpcRes = await res.json();
      if (res.status === 401) {
        setAuthModalOpen(true);
      }
      const elapsed = parseFloat((performance.now() - start).toFixed(2));
      setMcpTraces((prev) =>
        [
          {
            id: `mcp-${Date.now()}`,
            timestamp: makeTimestamp(),
            toolName,
            requestPayload: JSON.stringify(rpcReq, null, 2),
            responsePayload: JSON.stringify(rpcRes, null, 2),
            executionMs: elapsed,
            status: rpcRes.error ? ('error' as const) : ('ok' as const),
          },
          ...prev,
        ].slice(0, 20)
      );
      if (toolName === 'triad_acquire_lock' && rpcRes.result?.data?.acquired) {
        const d = rpcRes.result.data;
        setActiveLocks((prev) => ({
          ...prev,
          [d.lock_key]: {
            key: d.lock_key,
            resourceId: String(args.resource_id || 'inventory_sku_993'),
            shardId: d.shard_id,
            strategy: 'SHARDED_TRIAD',
            clientId: d.client_id || `mcp:${authStatus.operatorId || 'operator'}`,
            acquiredAt: Date.now(),
            expiresAt: Date.now() + Number(args.ttl_ms || 5000),
            durationMax: Number(args.ttl_ms || 5000),
            latencyMs: d.latency_ms,
          },
        }));
      }
      if (toolName === 'triad_audit_transaction' && rpcRes.result?.data) {
        setAudits((prev) => [rpcRes.result.data, ...prev].slice(0, 20));
      }
    } catch (err) {
      console.error('MCP call failed:', err);
    }
  };

  const handlePasteTelemetry = (jsonText: string): string | null => {
    try {
      if (!jsonText.trim()) return 'Paste JSON array is empty.';
      if (jsonText.length > 256000) return 'Payload exceeds 256KB safety limit.';
      const parsed = JSON.parse(jsonText);
      const arr = Array.isArray(parsed) ? parsed : [parsed];
      if (arr.length === 0 || arr.length > 500) {
        return 'Batch import must contain between 1 and 500 telemetry records.';
      }
      const allowedTypes = new Set<LogEntry['type']>(['info', 'success', 'failed', 'expired', 'system', 'warn']);
      const mapped: LogEntry[] = arr.map((raw: unknown, idx: number) => {
        const item = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
        const rawType = typeof item.type === 'string' ? item.type.toLowerCase() : 'success';
        const safeType: LogEntry['type'] = allowedTypes.has(rawType as LogEntry['type'])
          ? (rawType as LogEntry['type'])
          : 'success';
        const safeKey =
          typeof item.key === 'string'
            ? item.key.replace(/[^a-zA-Z0-9:._-]/g, '_').slice(0, 96)
            : 'lock:imported_res:b0';
        const parsedLat = typeof item.latency === 'number' ? item.latency : parseFloat(String(item.latency || ''));
        const safeLat = Number.isFinite(parsedLat) ? Math.min(60000, Math.max(0.01, parsedLat)) : 0.14;
        return {
          id: typeof item.id === 'string' ? item.id.slice(0, 64) : `paste-${Date.now()}-${idx}`,
          timestamp: typeof item.timestamp === 'string' ? item.timestamp.slice(0, 32) : makeTimestamp(),
          type: safeType,
          operation: typeof item.operation === 'string' ? item.operation.slice(0, 24) : 'SET NX PX',
          key: safeKey,
          latency: safeLat,
          message:
            typeof item.message === 'string'
              ? item.message.slice(0, 200)
              : `Imported ${safeKey}`,
        };
      });
      const ok = mapped.filter((m) => m.type === 'success').length;
      const fail = mapped.filter((m) => m.type === 'failed').length;
      const avg = mapped.reduce((acc, m) => acc + (m.latency || 0), 0) / Math.max(1, mapped.length);
      setLogs(mapped);
      setHistory([
        {
          timeLabel: 'Imported',
          successes: ok,
          failures: fail,
          avgLatency: parseFloat(avg.toFixed(2)),
          minLatency: Math.min(...mapped.map((m) => m.latency || avg)),
          maxLatency: Math.max(...mapped.map((m) => m.latency || 0)),
          totalRequests: mapped.length,
          p95Latency: parseFloat((avg * 1.3).toFixed(2)),
          shardedLatency: parseFloat(avg.toFixed(2)),
          evalshaLatency: 0,
          hashSkipRate: metrics.hashSkipPct,
          bandwidthReductionPct: metrics.bandwidthReductionPct,
        },
      ]);
      setStats({
        cumulativeAcquires: mapped.length,
        cumulativeSuccesses: ok,
        cumulativeFailures: fail,
        cumulativeExpirations: 0,
      });
      return null;
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : 'Parse error';
      return `Invalid JSON: ${msg}`;
    }
  };

  const sekedEvaluation = useMemo(() => {
    const nodeCount = Math.max(1, nodes.length);
    const dirtyNodeCount = nodes.filter((n) => n.dirty).length;
    const avgDeviationMm = nodes.length > 0 ? nodes.reduce((acc, n) => acc + n.deviationMm, 0) / nodeCount : 0;
    const avgConfidence = nodes.length > 0 ? nodes.reduce((acc, n) => acc + n.confidence, 0) / nodeCount : 1;

    const primitives = deriveSekedPrimitivesFromTelemetry({
      face: activeFace,
      profile: sekedProfile,
      contentionLevel,
      activeLocksCount: Object.keys(activeLocks).length,
      shardCount: license.shardCount,
      quarantinedCount: quarantinedResources.length,
      auditChainValid,
      latestAuditVerdict: audits[0]?.verdict,
      shardedAvgLatencyMs: metrics.shardedAvgLatencyMs,
      evalshaAvgLatencyMs: metrics.evalshaAvgLatencyMs,
      hashSkipPct: metrics.hashSkipPct,
      bandwidthReductionPct: metrics.bandwidthReductionPct,
      ringBufferUsed: metrics.ringBufferUsed,
      ringBufferCapacity: metrics.ringBufferCapacity,
      droppedAmbientCount: metrics.droppedAmbientCount,
      nodeCount,
      dirtyNodeCount,
      avgDeviationMm,
      avgConfidence,
      blackoutActive,
      impulseStormActive,
      deadbandFilterEnabled: edgeConfig.deadbandFilterEnabled,
      priorityDropperEnabled: edgeConfig.priorityDropperEnabled,
      ismProfile,
    });

    const lead = nodes[0];
    return evaluateSekedState({
      primitives,
      profile: sekedProfile,
      face: activeFace,
      deltaMm: lead
        ? {
            dx: lead.vel.x,
            dy: lead.vel.y,
            dz: lead.vel.z,
            deadbandSuppressed: lead.deadbandSuppressed,
          }
        : undefined,
    });
  }, [
    activeFace,
    sekedProfile,
    nodes,
    contentionLevel,
    activeLocks,
    license.shardCount,
    quarantinedResources.length,
    auditChainValid,
    audits,
    metrics,
    blackoutActive,
    impulseStormActive,
    edgeConfig.deadbandFilterEnabled,
    edgeConfig.priorityDropperEnabled,
    ismProfile,
  ]);

  const activeFaceMeta = FACE_META.find((f) => f.id === activeFace)!;
  const hasFailClosedAlert = Boolean(backendErrors.redis || backendErrors.core || apiConnectionStatus === 'error');

  if (showLanding) {
    return (
      <TriadLanding
        onEnterConsole={() => {
          setShowLanding(false);
          if (typeof window !== 'undefined' && window.location.pathname === '/landing') {
            window.history.replaceState({}, '', '/');
          }
        }}
      />
    );
  }

  return (
    <div className="h-screen w-screen overflow-hidden relative bg-[#070A0F] text-slate-100 select-none">
      {/* FULL-VIEWPORT 3D SPATIAL ENGINE */}
      <div className="absolute inset-0 z-0">
        <TriadViewport3D
          activeFace={activeFace}
          nodes={nodes}
          ringBuffer={ringBuffer}
          activeLocks={activeLocks}
          shardCount={license.shardCount}
          latestAudit={audits[0] || null}
          cameraPreset={cameraPreset}
          cameraTriggerNonce={cameraNonce}
          isRunning={isRunning}
          octreeQueryActive={octreeQueryActive}
          onSelectTarget={setInspectedTarget}
        />
      </div>

      {/* STRICT 3-ZONE TOP BAR */}
      <header className="fixed top-0 left-0 right-0 h-14 z-20 px-6 bg-[#0B0F17]/95 border-b border-slate-800/80 flex items-center justify-between gap-8">
        {/* Zone 1: Brand Wordmark + Official VEKLOM Micro Mark */}
        <div className="flex items-center gap-2.5 whitespace-nowrap shrink-0">
          <VeklomMark size={24} variant="dark" />
          <span className="font-display text-base font-semibold tracking-tight text-white">
            Triad by Veklom
          </span>
        </div>

        {/* Zone 2: 5 Modular Face Nav Links */}
        <nav className="hidden md:flex items-center gap-6 overflow-x-auto" aria-label="Triad Modular Faces">
          {FACE_META.map((face) => {
            const isSelected = activeFace === face.id;
            const isUnlocked =
              license.tier === 'unprovisioned' || license.unlockedFaces.includes(face.id);
            return (
              <button
                key={face.id}
                onClick={() => handleSelectFace(face.id)}
                className={`text-sm font-medium whitespace-nowrap shrink-0 py-1 border-b-2 transition-colors flex items-center gap-1.5 cursor-pointer ${
                  isSelected
                    ? 'text-cyan-400 border-cyan-400'
                    : isUnlocked
                      ? 'text-slate-400 hover:text-slate-100 border-transparent'
                      : 'text-slate-500 hover:text-slate-300 border-transparent'
                }`}
              >
                {!isUnlocked && <Lock className="w-3 h-3 text-slate-500" />}
                <span>{face.navLabel}</span>
              </button>
            );
          })}
        </nav>

        {/* Zone 3: Operator Session & Entitlement Status */}
        <div className="shrink-0 flex items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setShowLanding(true);
              if (typeof window !== 'undefined') {
                window.history.replaceState({}, '', '/landing');
              }
            }}
            className="px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-900 text-xs font-medium text-slate-300 hover:text-white whitespace-nowrap shrink-0 cursor-pointer"
          >
            Overview
          </button>
          <button
            onClick={() => setAuthModalOpen(true)}
            className={`px-3 py-1.5 rounded-lg border text-xs font-medium whitespace-nowrap shrink-0 flex items-center gap-1.5 transition-colors cursor-pointer ${
              authStatus.authenticated
                ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300 hover:bg-emerald-900/60'
                : 'bg-slate-900 border-slate-700 text-slate-300 hover:text-white'
            }`}
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>{authStatus.authenticated ? authStatus.operatorId || 'Operator' : 'Operator Sign-In'}</span>
          </button>
          <button
            onClick={() => setLicenseModalOpen(true)}
            className={`px-4 py-1.5 rounded-lg border text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
              license.tier === 'unprovisioned'
                ? 'bg-amber-950/60 hover:bg-amber-900/60 border-amber-700 text-amber-200'
                : 'bg-slate-800 hover:bg-slate-700 border-slate-700 text-white'
            }`}
          >
            {license.tier === 'unprovisioned' ? 'Activate License' : license.label}
          </button>
        </div>
      </header>

      {/* NON-OCCLUDING TOP-LEFT TELEMETRY HUD */}
      <div className="fixed top-18 left-6 z-10 pointer-events-none max-w-xl space-y-2">
        <div>
          <nav
            aria-label="Breadcrumb"
            className="pointer-events-auto flex items-center gap-1.5 text-[11px] font-mono text-slate-400 mb-1"
          >
            <button
              type="button"
              onClick={() => handleSelectFace('swarm')}
              className="hover:text-cyan-400 transition-colors cursor-pointer"
            >
              Triad by Veklom
            </button>
            <span className="text-slate-600" aria-hidden="true">/</span>
            <span className="text-slate-500">Triad Engine</span>
            <span className="text-slate-600" aria-hidden="true">/</span>
            <span className="text-cyan-400 font-medium" aria-current="page">
              {activeFaceMeta.fullTitle}
            </span>
          </nav>
          <h1 className="font-display text-xl font-semibold text-white tracking-tight">
            {activeFaceMeta.fullTitle}
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Triad Console · Live Engine (triad-core + Redis + triadd)
          </p>
        </div>

        {/* Clean Unboxed Telemetry Line with Typographic Separators */}
        <div className="flex flex-wrap items-center gap-2 font-mono text-xs text-slate-300 tabular-nums">
          {activeFace === 'swarm' && (
            <>
              <span className="text-cyan-400">{customThresholds.deadbandMm.toFixed(1)}mm deadband</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span className="text-emerald-400">{metrics.bandwidthReductionPct.toFixed(1)}% bandwidth saved</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span>{metrics.ringBufferUsed}/24 ring buffer</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span>{nodes.length} live nodes</span>
            </>
          )}
          {activeFace === 'fintech' && (
            <>
              <span className="text-cyan-400">{metrics.shardedAvgLatencyMs.toFixed(2)} ms sharded</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span className="text-rose-400">{metrics.evalshaAvgLatencyMs.toFixed(2)} ms EVALSHA</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span>
                {Object.keys(activeLocks).length}{' '}
                {Object.keys(activeLocks).length === 1 ? 'active lease' : 'active leases'}
              </span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span>N_s={license.shardCount} shards</span>
            </>
          )}
          {activeFace === 'spatial' && (
            <>
              <span className="text-emerald-400">{metrics.hashSkipPct.toFixed(2)}% hashes skipped</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span className="text-cyan-400">{metrics.bandwidthReductionPct.toFixed(1)}% bandwidth saved</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span>DAG {metrics.dagRootHash ? metrics.dagRootHash.slice(0, 10) : 'awaiting'}</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span>{nodes.length} twin rigs</span>
            </>
          )}
          {activeFace === 'audit' && (
            <>
              <span className="text-emerald-400">
                {audits[0] ? `${audits[0].verdict} ${audits[0].consensusScore}%` : '3-Persona Ready'}
              </span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span className="text-cyan-400">
                SHA-256 {audits[0] ? audits[0].groundTruthSha256.slice(0, 10) : 'genesis'}
              </span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span>{ismProfile.replace('ISM_', 'ISM ')}</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span>{customThresholds.decayGateMs}ms decay gate</span>
            </>
          )}
          {activeFace === 'ingest' && (
            <>
              <span className="text-cyan-400">MCP :{edgeConfig.mcpPort}</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span className="text-emerald-400">{streamFrames.length} SSE frames</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span>{mcpTraces.length} RPC traces</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span>{edgeConfig.deadbandFilterEnabled ? 'Edge filter ON' : 'Edge bypass'}</span>
            </>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-400 tabular-nums">
          <span
            className={
              sekedEvaluation.directive === 'HALT'
                ? 'text-rose-400 font-semibold'
                : sekedEvaluation.directive === 'EXECUTE' || sekedEvaluation.directive === 'EXPAND'
                  ? 'text-emerald-400 font-semibold'
                  : 'text-amber-300 font-semibold'
            }
          >
            SEKED {sekedEvaluation.directive}
          </span>
          <span className="text-slate-600" aria-hidden="true">·</span>
          <span>σ {sekedEvaluation.ratios.sigma.toFixed(2)}</span>
          <span className="text-slate-600" aria-hidden="true">·</span>
          <span>CI {sekedEvaluation.ratios.ci.toFixed(2)}</span>
          <span className="text-slate-600" aria-hidden="true">·</span>
          <span>SI {sekedEvaluation.ratios.si.toFixed(2)}</span>
          <span className="text-slate-600" aria-hidden="true">·</span>
          <span>23B CRC32C {sekedEvaluation.wireFrame.crc32cHex}</span>
        </div>

        {/* Fail-Closed Backend / Unprovisioned Status Indicators */}
        {(hasFailClosedAlert || license.tier === 'unprovisioned') && (
          <div className="pointer-events-auto flex flex-col gap-1.5 pt-1">
            {license.tier === 'unprovisioned' && (
              <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-amber-950/75 border border-amber-700/70 text-[11px] text-amber-200">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                <span>Deployment unprovisioned. Activate a KMS-signed entitlement token.</span>
                <button
                  type="button"
                  onClick={() => setLicenseModalOpen(true)}
                  className="text-cyan-300 font-semibold hover:underline cursor-pointer shrink-0"
                >
                  Onboard
                </button>
              </div>
            )}
            {(backendErrors.redis || backendErrors.core) && (
              <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-rose-950/80 border border-rose-700/70 text-[11px] text-rose-200">
                <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                <span>
                  Fail-Closed (503):{' '}
                  {[backendErrors.redis && 'Redis unavailable', backendErrors.core && 'triad-core unavailable']
                    .filter(Boolean)
                    .join(' · ')}
                </span>
              </div>
            )}
          </div>
        )}

        {inspectedTarget && (
          <div className="pointer-events-auto inline-flex items-start gap-3 px-3.5 py-2.5 rounded-lg bg-[#0B0F17]/95 border border-cyan-500/35 text-xs shadow-lg">
            <div>
              <div className="flex items-center gap-2">
                <span className="font-medium text-white">{inspectedTarget.label}</span>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[9px] uppercase text-slate-300">
                  {inspectedTarget.kind}
                </span>
              </div>
              <div className="font-mono text-[11px] text-cyan-400 mt-0.5 tabular-nums">
                {inspectedTarget.summary}
              </div>
              <button
                type="button"
                onClick={() => {
                  const tabMap: Record<SceneInspectionTarget['kind'], DrawerTab> = {
                    node: 'analytics',
                    shard: 'locks',
                    persona: 'audit',
                    conduit: 'ingest',
                  };
                  setDrawerTab(tabMap[inspectedTarget.kind]);
                  setDrawerOpen(true);
                }}
                className="mt-1.5 inline-flex items-center gap-1 text-[11px] font-semibold text-cyan-300 hover:text-cyan-200 hover:underline cursor-pointer"
              >
                Open deeper view in Console →
              </button>
            </div>
            <button
              onClick={() => setInspectedTarget(null)}
              className="text-slate-500 hover:text-white cursor-pointer"
              aria-label="Clear selection"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}
      </div>

      {/* COLLAPSIBLE BOTTOM CONTROL DOCK */}
      <div
        className={`fixed left-1/2 -translate-x-1/2 z-20 transition-transform duration-200 max-w-[95vw] ${
          dockCollapsed ? 'bottom-0 translate-y-[calc(100%-34px)]' : 'bottom-5 translate-y-0'
        }`}
      >
        <div className="flex justify-center">
          <button
            onClick={() => setDockCollapsed((prev) => !prev)}
            className="px-3 py-1 rounded-t-lg bg-[#0B0F17]/95 border border-b-0 border-slate-800 text-[11px] font-medium text-slate-400 hover:text-white flex items-center gap-1 cursor-pointer"
          >
            {dockCollapsed ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
            <span>{dockCollapsed ? 'Show Controls (H)' : 'Hide Controls (H)'}</span>
          </button>
        </div>

        <div className="bg-[#0B0F17]/95 border border-slate-800 rounded-xl px-4 py-2.5 shadow-2xl flex flex-wrap items-center justify-center gap-3">
          {/* Mobile Face Switcher */}
          <div className="flex md:hidden items-center gap-1 bg-[#070A0F] p-1 rounded-lg border border-slate-800 overflow-x-auto max-w-full">
            {FACE_META.map((face) => {
              const isSelected = activeFace === face.id;
              return (
                <button
                  key={face.id}
                  onClick={() => handleSelectFace(face.id)}
                  className={`px-2 py-1 rounded text-[11px] font-medium whitespace-nowrap shrink-0 cursor-pointer ${
                    isSelected ? 'bg-cyan-500 text-slate-950 font-semibold' : 'text-slate-400'
                  }`}
                >
                  {face.navLabel}
                </button>
              );
            })}
          </div>

          {/* Live Tail / Freeze View Snapshot Hold */}
          <button
            onClick={() => setIsRunning((r) => !r)}
            title="Freeze client stream & 3D inspection frame without pausing backend triadd lock execution"
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer ${
              isRunning
                ? 'bg-slate-800 hover:bg-slate-700 text-slate-100'
                : 'bg-amber-500 hover:bg-amber-400 text-slate-950'
            }`}
          >
            {isRunning ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            <span>{isRunning ? 'Freeze View' : 'Resume Tail'}</span>
          </button>

          {/* Contention / Stress Level */}
          <div className="flex items-center gap-1 bg-[#070A0F] p-1 rounded-lg border border-slate-800">
            {(['low', 'medium', 'high', 'extreme'] as const).map((lvl) => (
              <button
                key={lvl}
                onClick={() => setContentionLevel(lvl)}
                className={`px-2.5 py-1 rounded text-[11px] font-medium capitalize whitespace-nowrap shrink-0 cursor-pointer ${
                  contentionLevel === lvl
                    ? 'bg-cyan-500 text-slate-950 font-semibold'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {lvl}
              </button>
            ))}
          </div>

          {/* Face-Specific Controls */}
          <div className="flex items-center gap-2">
            {activeFace === 'swarm' && (
              <>
                <button
                  onClick={() => handleTelemetryStep({})}
                  className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Step triad-core
                </button>
                <button
                  onClick={() => {
                    const next = !impulseStormActive;
                    setImpulseStormActive(next);
                    handleTelemetryStep({ impulseAll: next });
                  }}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium border whitespace-nowrap shrink-0 cursor-pointer ${
                    impulseStormActive
                      ? 'bg-cyan-500 text-slate-950 border-cyan-400 font-semibold'
                      : 'bg-[#070A0F] border-slate-800 text-slate-300 hover:border-slate-600'
                  }`}
                >
                  {impulseStormActive ? 'Clear Impulse Flag' : 'Impulse Priority Burst'}
                </button>
                <button
                  onClick={() =>
                    handleTelemetryStep({ driftNodeId: nodes[0]?.id || 'node-01' })
                  }
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#070A0F] border border-slate-800 text-rose-300 hover:border-rose-600 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Inject 15mm Drift
                </button>
                <button
                  onClick={() => {
                    const next = !blackoutActive;
                    setBlackoutActive(next);
                    handleTelemetryStep({
                      signalAgeMs: next ? customThresholds.decayGateMs + 100 : 12,
                    });
                  }}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium border whitespace-nowrap shrink-0 cursor-pointer ${
                    blackoutActive
                      ? 'bg-amber-500 text-slate-950 border-amber-400 font-semibold'
                      : 'bg-[#070A0F] border-slate-800 text-amber-300 hover:border-amber-600'
                  }`}
                >
                  {blackoutActive ? 'Restore Signal' : '400ms Blackout'}
                </button>
              </>
            )}

            {activeFace === 'fintech' && (
              <>
                <button
                  onClick={() => handleAcquireLock('SHARDED_TRIAD')}
                  className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Acquire Sharded Lock
                </button>
                <button
                  onClick={() => handleAcquireLock('EVALSHA')}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#070A0F] border border-slate-800 text-rose-300 hover:border-rose-600 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Run Legacy EVALSHA
                </button>
              </>
            )}

            {activeFace === 'spatial' && (
              <>
                <button
                  onClick={() => setOctreeQueryActive((q) => !q)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium border whitespace-nowrap shrink-0 cursor-pointer ${
                    octreeQueryActive
                      ? 'bg-cyan-500 text-slate-950 border-cyan-400 font-semibold'
                      : 'bg-[#070A0F] border-slate-800 text-slate-300 hover:border-slate-600'
                  }`}
                >
                  {octreeQueryActive ? 'Clear Octree Query' : 'Query Spatial Octree'}
                </button>
                <button
                  onClick={() =>
                    handleTelemetryStep({ driftNodeId: nodes[1]?.id || 'node-02' })
                  }
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#070A0F] border border-slate-800 text-cyan-300 hover:border-cyan-600 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Trigger Dirty Branch
                </button>
              </>
            )}

            {activeFace === 'audit' && (
              <>
                <button
                  onClick={() => handleRunAudit(false)}
                  className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Run 3-Persona Audit
                </button>
                <button
                  onClick={() => handleRunAudit(true)}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#070A0F] border border-slate-800 text-amber-300 hover:border-amber-600 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Test Drift Fault
                </button>
              </>
            )}

            {activeFace === 'ingest' && (
              <>
                <button
                  onClick={() =>
                    handleCallMcpTool('triad_acquire_lock', {
                      resource_id: 'inventory_sku_993',
                      ttl_ms: 500,
                      shards: license.shardCount,
                    })
                  }
                  disabled={!license.mcpEnabled}
                  className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  MCP Acquire Lock
                </button>
                <button
                  onClick={() => handleCallMcpTool('triad_get_dag_root', {})}
                  disabled={!license.mcpEnabled}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#070A0F] border border-slate-800 text-slate-300 disabled:text-slate-600 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  MCP Get DAG Root
                </button>
              </>
            )}
          </div>

          {/* Camera Presets */}
          <div className="flex items-center gap-1 bg-[#070A0F] p-1 rounded-lg border border-slate-800">
            {(['overview', 'hub', 'top', 'low'] as const).map((cam) => (
              <button
                key={cam}
                onClick={() => {
                  setCameraPreset(cam);
                  setCameraNonce((n) => n + 1);
                }}
                className={`px-2 py-1 rounded text-[11px] capitalize whitespace-nowrap shrink-0 cursor-pointer ${
                  cameraPreset === cam
                    ? 'bg-slate-800 text-white font-medium'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {cam}
              </button>
            ))}
          </div>

          {/* Open Slide-Over Console Drawer */}
          <button
            onClick={() => setDrawerOpen((o) => !o)}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-white flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <PanelRightOpen className="w-3.5 h-3.5 text-cyan-400" />
            <span>{drawerOpen ? 'Close Console' : 'Open Console'}</span>
          </button>
        </div>
      </div>

      {/* SLIDE-OVER DIAGNOSTICS & ANALYTICS DRAWER */}
      <WorkstationDrawer
        isOpen={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        activeTab={drawerTab}
        onTabChange={setDrawerTab}
        activeFace={activeFace}
        license={license}
        nodes={nodes}
        selectedNodeId={inspectedTarget?.kind === 'node' ? inspectedTarget.id : null}
        history={history}
        logs={logs}
        activeLocks={activeLocks}
        audits={audits}
        mcpTraces={mcpTraces}
        streamFrames={streamFrames}
        ringBuffer={ringBuffer}
        metrics={metrics}
        customThresholds={customThresholds}
        onUpdateThresholds={setCustomThresholds}
        edgeConfig={edgeConfig}
        onUpdateEdgeConfig={setEdgeConfig}
        stats={stats}
        dataSourceMode={dataSourceMode}
        onDataSourceChange={setDataSourceMode}
        apiConnectionStatus={apiConnectionStatus}
        backendErrors={backendErrors}
        onAcquireLock={handleAcquireLock}
        onRenewLock={handleRenewLock}
        onForceEvictLock={handleForceEvictLock}
        onStepTelemetry={() => handleTelemetryStep({})}
        onVerifyAuditChain={handleVerifyAuditChain}
        onResetAll={handleResetAll}
        onClearLogs={() => setLogs([])}
        onClearStreamFrames={() => setStreamFrames([])}
        onPasteTelemetry={handlePasteTelemetry}
        ismProfile={ismProfile}
        onChangeIsmProfile={setIsmProfile}
        onRunAudit={handleRunAudit}
        authToken={authToken}
        authStatus={authStatus}
        auditChainValid={auditChainValid}
        quarantinedResources={quarantinedResources}
        onAuthorizeAudit={handleAuthorizeAudit}
        onOpenAuthModal={() => setAuthModalOpen(true)}
        onSyncFromServer={syncFromServer}
        onCallMcpTool={handleCallMcpTool}
        onCallMcpMethod={handleCallMcpMethod}
        onOpenLicenseModal={() => setLicenseModalOpen(true)}
        sekedEvaluation={sekedEvaluation}
        sekedProfile={sekedProfile}
        onChangeSekedProfile={setSekedProfile}
      />

      {/* ONBOARDING, KMS ENTITLEMENT & ISM READINESS MODAL */}
      <LicenseModal
        isOpen={licenseModalOpen}
        onClose={() => setLicenseModalOpen(false)}
        currentLicense={license}
        authToken={authToken}
        onRequireAuth={() => setAuthModalOpen(true)}
        onActivateLicense={(newLic) => {
          setLicense(newLic);
          if (newLic.unlockedFaces.length > 0 && !newLic.unlockedFaces.includes(activeFace)) {
            setActiveFace(newLic.unlockedFaces[0]);
          }
        }}
      />

      {/* OPERATOR AUTHENTICATION & FIRST-RUN CLAIM MODAL */}
      <OperatorAuthModal
        isOpen={authModalOpen}
        onClose={() => setAuthModalOpen(false)}
        authStatus={authStatus}
        authToken={authToken}
        onAuthenticated={(token, nextStatus) => {
          setAuthToken(token);
          setAuthStatus(nextStatus);
        }}
        onLoggedOut={() => {
          setAuthToken(null);
          setAuthStatus((prev) => ({
            ...prev,
            authenticated: false,
            operatorId: null,
          }));
        }}
      />
    </div>
  );
}
