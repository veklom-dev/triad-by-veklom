import type {
  SpatialNodeState,
  TelemetryStepNodeInput,
  TriadMetricsSnapshot,
  Vec3,
} from '../types/triad';

export const DEADBAND_MM = 0.8;
export const DRIFT_RESET_MM = 15.0;
export const CONFIDENCE_DECAY_MS = 400;
export const RING_BUFFER_CAPACITY = 24;

export function distMm(a: Vec3, b: Vec3): number {
  const dx = a.x - b.x;
  const dy = a.y - b.y;
  const dz = a.z - b.z;
  // Scene unit: 1 unit = 100mm -> convert scene delta to mm
  return Math.sqrt(dx * dx + dy * dy + dz * dz) * 100;
}

export function computeOctreeCell(pos: Vec3): string {
  const octX = pos.x >= 0 ? '1' : '0';
  const octY = pos.y >= 1.2 ? '1' : '0';
  const octZ = pos.z >= 0 ? '1' : '0';
  return `OCT-${octX}${octY}${octZ}`;
}

export function formatNodeDisplay(node: SpatialNodeState): string {
  return `${node.label} (${node.octreeCell}) · Δp=${node.deviationMm.toFixed(3)}mm · conf=${Math.round(
    node.confidence * 100
  )}%`;
}

export function createEmptyMetricsSnapshot(): TriadMetricsSnapshot {
  return {
    dagRootHash: '',
    totalHashEvaluations: 0,
    hashesExecuted: 0,
    hashesSkipped: 0,
    hashSkipPct: 0,
    bandwidthReductionPct: 0,
    packetsSuppressed: 0,
    packetsTransmitted: 0,
    droppedAmbientCount: 0,
    resetEventsCount: 0,
    decayLockoutCount: 0,
    ringBufferCapacity: RING_BUFFER_CAPACITY,
    ringBufferUsed: 0,
    shardedAvgLatencyMs: 0,
    evalshaAvgLatencyMs: 0,
  };
}

/**
 * Builds deterministic metric-coordinate input payloads from existing live nodes
 * (or canonical calibration ring positions when initializing a manual step) for
 * explicit `POST /api/telemetry/step` requests to the compiled Rust `triad-core` daemon.
 */
export function buildTelemetryStepInputs(
  currentNodes: SpatialNodeState[],
  options: {
    count?: number;
    driftNodeId?: string | null;
    driftOffsetMeters?: number;
    signalAgeMs?: number;
    impulseAll?: boolean;
  } = {}
): TelemetryStepNodeInput[] {
  const targetCount = Math.max(1, Math.min(24, options.count ?? (currentNodes.length || 12)));
  const signalAgeMs = options.signalAgeMs ?? 12;
  const driftOffset = options.driftOffsetMeters ?? 0.22; // 22mm > 15.0mm drift reset

  if (currentNodes.length > 0) {
    return currentNodes.slice(0, targetCount).map((n, idx) => {
      const addDrift = options.driftNodeId === n.id ? driftOffset : 0;
      const impulse = Boolean(options.impulseAll && idx % 2 === 0) || addDrift > 0;
      return {
        nodeId: n.id,
        label: n.label,
        sector: n.sector,
        pReal: [
          Number((n.pReal.x + addDrift).toFixed(4)),
          Number(n.pReal.y.toFixed(4)),
          Number(n.pReal.z.toFixed(4)),
        ],
        isImpulse: impulse,
        signalAgeMs,
      };
    });
  }

  const inputs: TelemetryStepNodeInput[] = [];
  for (let i = 0; i < targetCount; i++) {
    const angle = (i / targetCount) * Math.PI * 2;
    const ring = i % 3;
    const radius = 2.6 + ring * 1.15;
    const nodeId = `node-${String(i + 1).padStart(2, '0')}`;
    const addDrift = options.driftNodeId === nodeId ? driftOffset : 0;
    const px = Number((Math.cos(angle) * radius + addDrift).toFixed(4));
    const py = Number((0.85 + (i % 4) * 0.35).toFixed(4));
    const pz = Number((Math.sin(angle) * radius).toFixed(4));
    inputs.push({
      nodeId,
      label: `Triad-Node-${String(i + 1).padStart(2, '0')}`,
      sector: computeOctreeCell({ x: px, y: py, z: pz }),
      pReal: [px, py, pz],
      isImpulse: Boolean(options.impulseAll && i % 2 === 0) || addDrift > 0,
      signalAgeMs,
    });
  }
  return inputs;
}
