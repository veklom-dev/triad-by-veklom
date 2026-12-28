import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import { Check, Copy, ShieldCheck } from 'lucide-react';
import { ISM_BASELINE_LABEL } from '../lib/triadApiCliSpec';
import type {
  AuditFlowLogNode,
  AuditRecord,
  IsmBaselineProfile,
  LogEntry,
  PersonaOpinion,
} from '../types/triad';

interface AuditConsensusFlowD3Props {
  audit: AuditRecord | null;
  recentLogs: LogEntry[];
  dagRootHash: string;
  ismProfile: IsmBaselineProfile;
  deadbandMm: number;
  onRunAudit?: (forceAnomaly: boolean, simulateInjection?: boolean) => void;
}

interface FlowNodeDatum {
  id: string;
  stage: 'log' | 'gate' | 'persona' | 'proof';
  x: number;
  y: number;
  w: number;
  h: number;
  title: string;
  subtitle: string;
  meta: string;
  accent: string;
  detailTitle: string;
  detailBody: string;
  copyValue?: string;
}

interface FlowLinkDatum {
  id: string;
  source: [number, number];
  target: [number, number];
  color: string;
  dashed?: boolean;
  opacity?: number;
}

const STANCE_COLOR: Record<PersonaOpinion['stance'], string> = {
  APPROVE: '#10b981',
  WARN: '#f59e0b',
  BLOCK: '#f43f5e',
};

const VERDICT_COLOR: Record<AuditRecord['verdict'], string> = {
  APPROVED: '#10b981',
  QUARANTINED: '#f59e0b',
  REJECTED: '#f43f5e',
};

function shortHash(h: string, len = 10): string {
  return h ? `${h.slice(0, len)}...` : 'pending';
}

function truncateLabel(str: string, max = 19): string {
  return str.length > max ? `${str.slice(0, max - 1)}…` : str;
}

export const AuditConsensusFlowD3: React.FC<AuditConsensusFlowD3Props> = ({
  audit,
  recentLogs,
  dagRootHash,
  ismProfile,
  deadbandMm,
  onRunAudit,
}) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [selectedNode, setSelectedNode] = useState<FlowNodeDatum | null>(null);
  const [copiedHash, setCopiedHash] = useState(false);

  const flowLogs: AuditFlowLogNode[] = useMemo(() => {
    if (audit?.auditFlowLogs && audit.auditFlowLogs.length > 0) {
      return audit.auditFlowLogs.slice(-4);
    }
    return recentLogs.slice(-4).map((l) => ({
      id: l.id,
      timestamp: l.timestamp,
      operation: l.operation,
      key: l.key,
      latencyMs: l.latency,
      type: l.type,
      entrySha256: `${l.id.replace(/[^a-f0-9]/gi, '').padEnd(16, 'a').slice(0, 16)}`,
    }));
  }, [audit, recentLogs]);

  const { nodes, links } = useMemo(() => {
    const builtNodes: FlowNodeDatum[] = [];
    const builtLinks: FlowLinkDatum[] = [];

    // Column 1: Transaction Logs (up to 4)
    const logsToRender = flowLogs.length > 0 ? flowLogs : [
      {
        id: 'empty-log',
        timestamp: '--:--:--',
        operation: 'IDLE',
        key: 'awaiting_tx_log',
        type: 'info' as const,
        entrySha256: '0000000000000000',
      },
    ];
    const logCount = logsToRender.length;
    const logH = 50;
    const logGap = 14;
    const totalLogH = logCount * logH + (logCount - 1) * logGap;
    const startLogY = Math.max(18, (300 - totalLogH) / 2);

    const logNodes: FlowNodeDatum[] = logsToRender.map((l, idx) => {
      const y = startLogY + idx * (logH + logGap);
      const color =
        l.type === 'failed'
          ? '#f43f5e'
          : l.type === 'warn' || l.type === 'expired'
            ? '#f59e0b'
            : l.type === 'success'
              ? '#22d3ee'
              : '#64748b';
      return {
        id: `log-${l.id}-${idx}`,
        stage: 'log',
        x: 10,
        y,
        w: 158,
        h: logH,
        title: `${l.operation}${l.latencyMs !== undefined ? ` · ${l.latencyMs}ms` : ''}`,
        subtitle: truncateLabel(l.key, 21),
        meta: `H:${shortHash(l.entrySha256, 8)}`,
        accent: color,
        detailTitle: `Transaction Log · ${l.operation}`,
        detailBody: `Key: ${l.key} · Time: ${l.timestamp} · Entry SHA-256: ${l.entrySha256}`,
        copyValue: l.entrySha256,
      };
    });
    builtNodes.push(...logNodes);

    // Column 2: Sparse Merkle DAG & ACSC ISM Gate
    const guardrails = audit?.aiGuardrails;
    const gateBlocked = guardrails?.injectionDetected || guardrails?.scopeViolation;
    const gateWarn = guardrails?.driftResetTriggered;
    const gateColor = gateBlocked ? '#f43f5e' : gateWarn ? '#f59e0b' : '#22d3ee';
    const activeProfile = audit?.ismProfile || ismProfile;
    const gateNode: FlowNodeDatum = {
      id: 'merkle-ism-gate',
      stage: 'gate',
      x: 212,
      y: 92,
      w: 142,
      h: 116,
      title: 'Merkle + ISM Gate',
      subtitle: `${activeProfile.replace('ISM_', 'ISM ')}`,
      meta: `DAG ${shortHash(audit?.dagRootHash || dagRootHash, 8)}`,
      accent: gateColor,
      detailTitle: `Sparse Merkle DAG & ${activeProfile} Gate (${ISM_BASELINE_LABEL})`,
      detailBody: `Deadband: ${deadbandMm.toFixed(1)}mm · Injection: ${
        guardrails?.injectionDetected ? 'BLOCKED' : 'CLEAR'
      } · Scope: ${guardrails?.scopeViolation ? 'VIOLATION' : 'VALID'} · Controls: ${(
        guardrails?.ismControlsChecked || ['ism-principle-pro-01', 'ism-principle-det-01']
      ).join(', ')}`,
      copyValue: audit?.dagRootHash || dagRootHash,
    };
    builtNodes.push(gateNode);

    // Column 3: 3-Persona Debate Nodes
    const defaultOpinions: PersonaOpinion[] = [
      {
        persona: 'Reflex',
        role: 'Latency & Boundary',
        stance: 'APPROVE',
        confidence: 0.98,
        latencyBudgetMs: 0.12,
        rationale: 'Awaiting live audit execution.',
      },
      {
        persona: 'Architect',
        role: 'Kelvin-Voigt & Scope',
        stance: 'APPROVE',
        confidence: 0.99,
        latencyBudgetMs: 0.11,
        rationale: 'Awaiting live audit execution.',
      },
      {
        persona: 'Anchor',
        role: 'ISM & SHA-256 Proof',
        stance: 'APPROVE',
        confidence: 1.0,
        latencyBudgetMs: 0.12,
        rationale: 'Awaiting live audit execution.',
      },
    ];
    const opinions = audit?.opinions?.length === 3 ? audit.opinions : defaultOpinions;
    const personaNodes: FlowNodeDatum[] = opinions.map((op, idx) => {
      const y = 24 + idx * 96;
      const accent = STANCE_COLOR[op.stance];
      return {
        id: `persona-${op.persona}`,
        stage: 'persona',
        x: 398,
        y,
        w: 158,
        h: 74,
        title: `${op.persona} · ${op.stance}`,
        subtitle: `${Math.round(op.confidence * 100)}% conf · ${op.latencyBudgetMs}ms`,
        meta: truncateLabel(op.role, 22),
        accent,
        detailTitle: `${op.persona} (${op.role}) — ${op.stance}`,
        detailBody: op.rationale,
      };
    });
    builtNodes.push(...personaNodes);

    // Column 4: Cryptographic SHA-256 Proof
    const verdict = audit?.verdict || 'APPROVED';
    const proofColor = VERDICT_COLOR[verdict];
    const proofHash = audit?.groundTruthSha256 || dagRootHash;
    const humanDecision = audit?.humanAuthorization
      ? `${audit.humanAuthorization.decision} by ${audit.humanAuthorization.operatorId}`
      : guardrails?.requiresHumanApproval
        ? 'OPERATOR APPROVAL REQUIRED'
        : 'AUTO-CLEAR';
    const proofNode: FlowNodeDatum = {
      id: 'sha256-proof',
      stage: 'proof',
      x: 598,
      y: 82,
      w: 132,
      h: 136,
      title: audit ? verdict : 'IDLE',
      subtitle: audit ? `${audit.consensusScore.toFixed(1)}% consensus` : 'Awaiting live audit',
      meta: `SHA ${shortHash(proofHash, 9)}`,
      accent: audit ? proofColor : '#64748b',
      detailTitle: `SHA-256 Validation Proof · ${audit ? verdict : 'IDLE'}`,
      detailBody: audit
        ? `Target: ${audit.targetResource} · Human Gate: ${humanDecision} · Prev: ${shortHash(
            audit.prevAuditSha256 || '',
            10
          )} · Digest: ${proofHash}`
        : 'No persisted audit selected. Run an authenticated 3-Persona Audit to generate a chained SHA-256 proof.',
      copyValue: proofHash,
    };
    builtNodes.push(proofNode);

    // Links: Logs -> Merkle/ISM Gate
    logNodes.forEach((ln, idx) => {
      builtLinks.push({
        id: `l-gate-${idx}`,
        source: [ln.x + ln.w, ln.y + ln.h / 2],
        target: [gateNode.x, gateNode.y + 24 + idx * Math.max(14, 68 / Math.max(1, logNodes.length - 1 || 1))],
        color: ln.accent,
        opacity: 0.65,
      });
    });

    // Links: Gate -> 3 Personas
    personaNodes.forEach((pn, idx) => {
      builtLinks.push({
        id: `gate-p-${idx}`,
        source: [gateNode.x + gateNode.w, gateNode.y + 26 + idx * 32],
        target: [pn.x, pn.y + pn.h / 2],
        color: pn.accent,
        opacity: 0.78,
      });
    });

    // Inter-Persona Consensus Debate Edges (Reflex <-> Architect <-> Anchor)
    builtLinks.push(
      {
        id: 'debate-r-a',
        source: [personaNodes[0].x + personaNodes[0].w / 2, personaNodes[0].y + personaNodes[0].h],
        target: [personaNodes[1].x + personaNodes[1].w / 2, personaNodes[1].y],
        color: '#64748b',
        dashed: true,
        opacity: 0.7,
      },
      {
        id: 'debate-a-an',
        source: [personaNodes[1].x + personaNodes[1].w / 2, personaNodes[1].y + personaNodes[1].h],
        target: [personaNodes[2].x + personaNodes[2].w / 2, personaNodes[2].y],
        color: '#64748b',
        dashed: true,
        opacity: 0.7,
      }
    );

    // Links: 3 Personas -> SHA-256 Validation Proof
    personaNodes.forEach((pn, idx) => {
      builtLinks.push({
        id: `p-proof-${idx}`,
        source: [pn.x + pn.w, pn.y + pn.h / 2],
        target: [proofNode.x, proofNode.y + 30 + idx * 38],
        color: pn.accent,
        opacity: 0.82,
      });
    });

    return { nodes: builtNodes, links: builtLinks };
  }, [audit, flowLogs, dagRootHash, ismProfile, deadbandMm]);

  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    // Column Header Labels
    const headers = [
      { x: 10, text: '1. TRANSACTION LOGS' },
      { x: 212, text: '2. MERKLE + ISM GATE' },
      { x: 398, text: '3. 3-PERSONA DEBATE' },
      { x: 598, text: '4. SHA-256 PROOF' },
    ];

    svg
      .append('g')
      .selectAll('text')
      .data(headers)
      .join('text')
      .attr('x', (d) => d.x)
      .attr('y', 13)
      .attr('fill', '#64748b')
      .attr('font-size', '9px')
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', '600')
      .text((d) => d.text);

    // Curved D3 Links
    const linkGen = d3
      .linkHorizontal<FlowLinkDatum, [number, number]>()
      .source((d) => d.source)
      .target((d) => d.target);

    const linkGroup = svg.append('g').attr('fill', 'none');

    linkGroup
      .selectAll('path')
      .data(links)
      .join('path')
      .attr('d', (d) => {
        if (d.dashed) {
          // Vertical consensus link between persona cards
          return `M ${d.source[0]} ${d.source[1]} L ${d.target[0]} ${d.target[1]}`;
        }
        return linkGen(d) || '';
      })
      .attr('stroke', (d) => d.color)
      .attr('stroke-width', (d) => (d.dashed ? 1.25 : 1.75))
      .attr('stroke-dasharray', (d) => (d.dashed ? '3,3' : 'none'))
      .attr('stroke-opacity', (d) => d.opacity ?? 0.75);

    // Interactive Node Cards
    const nodeGroups = svg
      .append('g')
      .selectAll<SVGGElement, FlowNodeDatum>('g')
      .data(nodes, (d) => d.id)
      .join('g')
      .attr('transform', (d) => `translate(${d.x}, ${d.y})`)
      .style('cursor', 'pointer')
      .on('click', (_event, d) => {
        setSelectedNode(d);
      })
      .on('mouseenter', function (_event, d) {
        d3.select(this).select('rect.node-bg').attr('stroke', d.accent).attr('stroke-width', 1.6);
      })
      .on('mouseleave', function (_event, d) {
        const isSelected = selectedNode?.id === d.id;
        d3.select(this)
          .select('rect.node-bg')
          .attr('stroke', isSelected ? d.accent : '#1e293b')
          .attr('stroke-width', isSelected ? 1.6 : 1);
      });

    // Card Background
    nodeGroups
      .append('rect')
      .attr('class', 'node-bg')
      .attr('width', (d) => d.w)
      .attr('height', (d) => d.h)
      .attr('rx', 6)
      .attr('fill', '#0B0F17')
      .attr('stroke', (d) => (selectedNode?.id === d.id ? d.accent : '#1e293b'))
      .attr('stroke-width', (d) => (selectedNode?.id === d.id ? 1.6 : 1));

    // Top Accent Bar
    nodeGroups
      .append('rect')
      .attr('x', 0)
      .attr('y', 0)
      .attr('width', (d) => d.w)
      .attr('height', 3)
      .attr('rx', 2)
      .attr('fill', (d) => d.accent);

    // Title
    nodeGroups
      .append('text')
      .attr('x', 9)
      .attr('y', 19)
      .attr('fill', '#f8fafc')
      .attr('font-size', '10.5px')
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', '600')
      .text((d) => d.title);

    // Subtitle
    nodeGroups
      .append('text')
      .attr('x', 9)
      .attr('y', 34)
      .attr('fill', '#cbd5e1')
      .attr('font-size', '9.5px')
      .attr('font-family', 'ui-sans-serif, system-ui, sans-serif')
      .text((d) => d.subtitle);

    // Metadata / Hash line
    nodeGroups
      .append('text')
      .attr('x', 9)
      .attr('y', (d) => d.h - 9)
      .attr('fill', (d) => d.accent)
      .attr('font-size', '9px')
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text((d) => d.meta);
  }, [nodes, links, selectedNode]);

  const activeDetail =
    selectedNode ||
    nodes.find((n) => n.id === 'sha256-proof') ||
    nodes[0] ||
    null;

  const handleCopyDigest = (val: string) => {
    navigator.clipboard.writeText(val);
    setCopiedHash(true);
    setTimeout(() => setCopiedHash(false), 1600);
  };

  return (
    <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-3.5 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="font-display text-xs font-semibold text-white flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
            <span>3-Persona Debate Consensus Flow (D3)</span>
          </h3>
          <p className="text-[11px] text-slate-400 mt-0.5">
            Live DAG connecting transaction logs to SHA-256 ground-truth proof
          </p>
        </div>
        {onRunAudit && (
          <button
            onClick={() => onRunAudit(false, false)}
            className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-medium text-cyan-300 cursor-pointer whitespace-nowrap shrink-0"
          >
            Refresh Proof
          </button>
        )}
      </div>

      <div className="w-full overflow-x-auto">
        <svg
          ref={svgRef}
          viewBox="0 0 740 310"
          className="w-full min-w-[540px] h-auto block select-none"
          role="img"
          aria-label="Real-time D3 consensus flow chart connecting transaction logs, 3-persona debate, and SHA-256 validation proof"
        />
      </div>

      {activeDetail && (
        <div className="bg-[#0B0F17] border border-slate-800 rounded p-2.5 flex items-start justify-between gap-2">
          <div className="min-w-0 space-y-0.5">
            <div className="text-[11px] font-semibold text-white truncate">
              {activeDetail.detailTitle}
            </div>
            <div className="font-mono text-[10px] text-slate-400 break-all leading-relaxed tabular-nums">
              {activeDetail.detailBody}
            </div>
          </div>
          {activeDetail.copyValue && (
            <button
              onClick={() => handleCopyDigest(activeDetail.copyValue!)}
              className="p-1.5 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-white shrink-0 cursor-pointer"
              title="Copy cryptographic hash"
            >
              {copiedHash ? (
                <Check className="w-3.5 h-3.5 text-emerald-400" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
            </button>
          )}
        </div>
      )}
    </div>
  );
};
