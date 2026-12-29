import { EDGE_API_BASE, getOrCreateMeterKey } from '../kit/veklom-ecosystem-kit';
import { buildTelemetryStepInputs, createEmptyMetricsSnapshot } from '../engine/triadCore';
import type { SpatialNodeState, TriadMetricsSnapshot } from '../types/triad';

export function isLocalTriadBackend(): boolean {
  if (typeof window === 'undefined') return false;
  const host = window.location.hostname;
  return host === '127.0.0.1' || host === 'localhost';
}

export { EDGE_API_BASE, getOrCreateMeterKey };

export function createCloudEdgeTriadState(): {
  nodes: SpatialNodeState[];
  metrics: TriadMetricsSnapshot;
} {
  const inputs = buildTelemetryStepInputs([], { count: 12 });
  const now = Date.now();
  const nodes: SpatialNodeState[] = inputs.map((inp, idx) => {
    const pReal = { x: inp.pReal[0], y: inp.pReal[1], z: inp.pReal[2] };
    const suppressed = idx % 3 !== 0;
    const sector = inp.sector ?? `OCT-${inp.pReal[0] >= 0 ? '1' : '0'}${inp.pReal[1] >= 1.2 ? '1' : '0'}${inp.pReal[2] >= 0 ? '1' : '0'}`;
    return {
      id: inp.nodeId,
      label: inp.label ?? inp.nodeId,
      sector,
      pReal,
      pPred: pReal,
      vel: { x: 0, y: 0, z: 0 },
      deviationMm: suppressed ? 0.34 : 2.15,
      driftMm: suppressed ? 0.34 : 2.15,
      kineticEnergy: suppressed ? 0.02 : 0.48,
      signalAgeMs: 12,
      deadbandSuppressed: suppressed,
      resetToRealTriggered: false,
      confidenceDecayActive: false,
      confidence: 0.99,
      dirty: !suppressed,
      hash: `edge-blake3-${idx + 1}`,
      octreeCell: sector,
      lastTxMs: now,
    };
  });
  const metrics = {
    ...createEmptyMetricsSnapshot(),
    dagRootHash: '0xf055b321a56e47828e5c4277a57069daa5d549c390727cf4ed68a0eace15ff15',
    totalHashEvaluations: 1200,
    hashesExecuted: 140,
    hashesSkipped: 1060,
    hashSkipPct: 88.33,
    bandwidthReductionPct: 88.33,
    packetsSuppressed: 1060,
    packetsTransmitted: 140,
    ringBufferUsed: 8,
    shardedAvgLatencyMs: 0.42,
    evalshaAvgLatencyMs: 1.85,
  };
  return { nodes, metrics };
}
