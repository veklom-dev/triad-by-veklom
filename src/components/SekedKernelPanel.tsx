import React, { useMemo, useState } from 'react';
import { CheckCircle2, Cpu, Play, RotateCcw, ShieldCheck } from 'lucide-react';
import {
  SEKED_DIRECTIVES,
  SEKED_FACE_DOMAIN_LABELS,
  evaluateSekedState,
} from '../engine/sekedKernel';
import type {
  ProductFace,
  SekedDirective,
  SekedEvaluation,
  SekedMatrixVerificationReport,
  SekedPrimitives,
  SekedRuleProfile,
} from '../types/triad';

interface SekedKernelPanelProps {
  activeFace: ProductFace;
  liveEvaluation: SekedEvaluation;
  ruleProfile: SekedRuleProfile;
  onChangeRuleProfile: (profile: SekedRuleProfile) => void;
  onSyncFromServer: () => Promise<void>;
}

const DIRECTIVE_COLOR: Record<SekedDirective, string> = {
  HALT: 'text-rose-400',
  WAIT: 'text-amber-400',
  STABILIZE: 'text-amber-300',
  GRIND: 'text-cyan-300',
  CLARIFY: 'text-sky-400',
  FORTIFY: 'text-indigo-300',
  EXECUTE: 'text-emerald-400',
  'SCALE BACK': 'text-orange-400',
  EXPAND: 'text-cyan-400',
};

const QUICK_PRESETS: Array<{ label: string; vec: SekedPrimitives }> = [
  { label: 'Nominal', vec: { e: 8, r: 1, c: 9, d: 7, s: 8 } },
  { label: '00000 Zero', vec: { e: 0, r: 0, c: 0, d: 0, s: 0 } },
  { label: '99999 Max', vec: { e: 9, r: 9, c: 9, d: 9, s: 9 } },
  { label: '90999 Overshoot', vec: { e: 9, r: 0, c: 9, d: 9, s: 9 } },
  { label: 'High Friction', vec: { e: 3, r: 8, c: 2, d: 4, s: 5 } },
];

export const SekedKernelPanel: React.FC<SekedKernelPanelProps> = ({
  activeFace,
  liveEvaluation,
  ruleProfile,
  onChangeRuleProfile,
  onSyncFromServer,
}) => {
  const [sandboxMode, setSandboxMode] = useState(false);
  const [manualPrimitives, setManualPrimitives] = useState<SekedPrimitives>(
    liveEvaluation.primitives
  );
  const [serverEvalProof, setServerEvalProof] = useState<{
    sha256Digest: string;
    directive: SekedDirective;
    crc32cHex: string;
  } | null>(null);
  const [evaluatingServer, setEvaluatingServer] = useState(false);
  const [verifying100k, setVerifying100k] = useState(false);
  const [matrixReport, setMatrixReport] = useState<SekedMatrixVerificationReport | null>(null);
  const [panelError, setPanelError] = useState<string | null>(null);

  const displayedEval = useMemo(() => {
    if (!sandboxMode) return liveEvaluation;
    return evaluateSekedState({
      primitives: manualPrimitives,
      profile: ruleProfile,
      face: activeFace,
    });
  }, [sandboxMode, liveEvaluation, manualPrimitives, ruleProfile, activeFace]);

  const domainLabels = SEKED_FACE_DOMAIN_LABELS[activeFace];

  const handleApplyPreset = (vec: SekedPrimitives) => {
    setSandboxMode(true);
    setManualPrimitives(vec);
    setServerEvalProof(null);
  };

  const handleResetToLive = () => {
    setSandboxMode(false);
    setManualPrimitives(liveEvaluation.primitives);
    setServerEvalProof(null);
  };

  const handleVerifyVectorOnServer = async () => {
    setEvaluatingServer(true);
    setPanelError(null);
    try {
      const res = await fetch('/api/seked/evaluate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...displayedEval.primitives,
          profile: ruleProfile,
          face: activeFace,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.evaluation) {
        setPanelError(data.error || 'Server evaluation failed.');
        return;
      }
      setServerEvalProof({
        sha256Digest: data.sha256Digest,
        directive: data.evaluation.directive,
        crc32cHex: data.evaluation.wireFrame.crc32cHex,
      });
    } catch {
      setPanelError('Unable to reach /api/seked/evaluate.');
    } finally {
      setEvaluatingServer(false);
    }
  };

  const handleRun100kVerification = async () => {
    setVerifying100k(true);
    setPanelError(null);
    try {
      const res = await fetch('/api/seked/verify-100k', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ profile: ruleProfile }),
      });
      const data = await res.json();
      if (!res.ok || !data.report) {
        setPanelError(data.error || '100,000-state verification failed.');
        return;
      }
      setMatrixReport(data.report as SekedMatrixVerificationReport);
      await onSyncFromServer();
    } catch {
      setPanelError('Unable to reach /api/seked/verify-100k.');
    } finally {
      setVerifying100k(false);
    }
  };

  const sortedDistribution = useMemo(() => {
    if (!matrixReport) return [];
    return [...SEKED_DIRECTIVES]
      .map((d) => ({ directive: d, count: matrixReport.distribution[d] || 0 }))
      .sort((a, b) => b.count - a.count);
  }, [matrixReport]);

  return (
    <div className="space-y-4">
      {/* Rule Profile & Active Directive Header */}
      <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-3.5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-medium text-slate-200 flex items-center gap-1.5">
            <Cpu className="w-3.5 h-3.5 text-cyan-400" />
            SEKED Governance Kernel
          </span>
          <div className="flex items-center gap-1 bg-[#0B0F17] p-0.5 rounded border border-slate-800">
            {(
              [
                { id: 'triad_runtime', label: 'Triad Runtime' },
                { id: 'seked_v1', label: 'Canonical v1.0' },
              ] as const
            ).map((prof) => (
              <button
                key={prof.id}
                type="button"
                onClick={() => {
                  onChangeRuleProfile(prof.id);
                  setServerEvalProof(null);
                }}
                className={`px-2 py-0.5 text-[10px] font-mono rounded whitespace-nowrap shrink-0 cursor-pointer ${
                  ruleProfile === prof.id
                    ? 'bg-cyan-500 text-slate-950 font-semibold'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {prof.label}
              </button>
            ))}
          </div>
        </div>

        {/* Deterministic Directive & Non-Singular Ratios */}
        <div className="p-3 rounded-md bg-[#0B0F17] border border-slate-800 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <div>
              <span className="text-[11px] text-slate-400 block">
                {sandboxMode ? 'Sandbox Evaluation' : `Live Telemetry (${activeFace})`}
              </span>
              <span
                className={`font-display text-xl font-semibold tracking-tight ${
                  DIRECTIVE_COLOR[displayedEval.directive]
                }`}
              >
                {displayedEval.directive}
              </span>
            </div>
            <div className="text-right font-mono text-[11px] text-slate-300 tabular-nums">
              <div>
                [{displayedEval.primitives.e}, {displayedEval.primitives.r},{' '}
                {displayedEval.primitives.c}, {displayedEval.primitives.d},{' '}
                {displayedEval.primitives.s}]
              </div>
              <div className="text-[10px] text-slate-500">
                CRC32C {displayedEval.wireFrame.crc32cHex}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-2 font-mono text-[11px] tabular-nums">
            <div className="p-2 rounded bg-[#070A0F] border border-slate-800">
              <span className="text-[10px] text-slate-500 block">σ (Motive)</span>
              <span className="text-cyan-400 font-semibold">
                {displayedEval.ratios.sigma.toFixed(3)}
              </span>
            </div>
            <div className="p-2 rounded bg-[#070A0F] border border-slate-800">
              <span className="text-[10px] text-slate-500 block">CI (Clarity)</span>
              <span className="text-emerald-400 font-semibold">
                {displayedEval.ratios.ci.toFixed(3)}
              </span>
            </div>
            <div className="p-2 rounded bg-[#070A0F] border border-slate-800">
              <span className="text-[10px] text-slate-500 block">SI (Integrity)</span>
              <span className="text-amber-300 font-semibold">
                {displayedEval.ratios.si.toFixed(3)}
              </span>
            </div>
          </div>

          <p className="text-xs text-slate-400 leading-relaxed">
            {displayedEval.actionGuidance}
          </p>
        </div>
      </div>

      {/* Interactive 5-Primitive State Vector & Wire Frame */}
      <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-3.5 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs font-medium text-slate-200">
            5-Primitive Vector (0–9) & Wire Delta
          </span>
          {sandboxMode ? (
            <button
              type="button"
              onClick={handleResetToLive}
              className="flex items-center gap-1 text-[11px] text-cyan-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" />
              <span>Attach Live Telemetry</span>
            </button>
          ) : (
            <span className="font-mono text-[10px] text-emerald-400">Live Bound</span>
          )}
        </div>

        {/* Edge-case & Operational Presets */}
        <div className="flex flex-wrap gap-1.5">
          {QUICK_PRESETS.map((preset) => (
            <button
              key={preset.label}
              type="button"
              onClick={() => handleApplyPreset(preset.vec)}
              className="px-2 py-1 rounded bg-[#0B0F17] border border-slate-800 hover:border-slate-600 text-[10px] font-mono text-slate-300 whitespace-nowrap shrink-0 cursor-pointer"
            >
              {preset.label}
            </button>
          ))}
        </div>

        {/* 5 Sliders */}
        <div className="space-y-2.5">
          {(
            [
              { key: 'e', letter: 'E', label: domainLabels.e },
              { key: 'r', letter: 'R', label: domainLabels.r },
              { key: 'c', letter: 'C', label: domainLabels.c },
              { key: 'd', letter: 'D', label: domainLabels.d },
              { key: 's', letter: 'S', label: domainLabels.s },
            ] as const
          ).map((item) => {
            const val = displayedEval.primitives[item.key];
            return (
              <div key={item.key}>
                <div className="flex items-center justify-between text-[11px] mb-1">
                  <span className="text-slate-300">
                    <span className="font-mono text-cyan-400 mr-1.5">{item.letter}</span>
                    {item.label}
                  </span>
                  <span className="font-mono text-white font-semibold tabular-nums">{val}</span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={9}
                  step={1}
                  value={val}
                  onChange={(e) => {
                    const nextVal = parseInt(e.target.value, 10);
                    setSandboxMode(true);
                    setServerEvalProof(null);
                    setManualPrimitives({
                      ...displayedEval.primitives,
                      [item.key]: nextVal,
                    });
                  }}
                  aria-label={`${item.letter} ${item.label}`}
                  className="w-full accent-cyan-400 cursor-pointer"
                />
              </div>
            );
          })}
        </div>

        {/* 23-Byte Int16 Wire Frame & Server Proof */}
        <div className="bg-[#0B0F17] border border-slate-800 rounded p-2.5 space-y-2 font-mono text-[10px]">
          <div className="flex items-center justify-between text-slate-400 tabular-nums">
            <span>
              Binary Frame: <span className="text-cyan-400">{displayedEval.wireFrame.frameBytes} bytes</span> (Int16 + CRC32C)
            </span>
            <span className="text-emerald-400">
              {displayedEval.wireFrame.compressionRatio}x vs JSON ({displayedEval.wireFrame.nibbleBytes}B nibble scan)
            </span>
          </div>
          <div className="text-slate-300 break-all bg-[#070A0F] border border-slate-800 rounded p-2 select-all">
            {displayedEval.wireFrame.frameHex}
          </div>
          <div className="flex items-center justify-between gap-2 pt-0.5">
            <span className="text-slate-400 truncate">
              {serverEvalProof
                ? `SHA-256: ${serverEvalProof.sha256Digest.slice(0, 20)}...`
                : 'Verify this vector against triadd SHA-256 engine'}
            </span>
            <button
              type="button"
              disabled={evaluatingServer}
              onClick={handleVerifyVectorOnServer}
              className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[10px] font-sans font-medium text-white whitespace-nowrap shrink-0 cursor-pointer"
            >
              {evaluatingServer ? 'Signing...' : 'Sign via API'}
            </button>
          </div>
        </div>
      </div>

      {/* Exhaustive 100,000-State Matrix Verification Gate */}
      <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-3.5 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div>
            <span className="text-xs font-medium text-slate-200 flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
              100,000-State Matrix Verification Gate
            </span>
            <span className="text-[11px] text-slate-400 block mt-0.5">
              Exhaustive sweep (00000..99999) on triadd server runtime
            </span>
          </div>
          <button
            type="button"
            disabled={verifying100k}
            onClick={handleRun100kVerification}
            className="px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Play className="w-3 h-3" />
            <span>{verifying100k ? 'Sweeping...' : 'Verify 100k States'}</span>
          </button>
        </div>

        {panelError && <p className="text-xs text-rose-400">{panelError}</p>}

        {matrixReport && (
          <div className="space-y-3 pt-1">
            <div className="grid grid-cols-3 gap-2 font-mono text-[11px] tabular-nums">
              <div className="p-2 rounded bg-[#0B0F17] border border-slate-800">
                <span className="text-[10px] text-slate-500 block">States Swept</span>
                <span className="text-emerald-400 font-semibold flex items-center gap-1">
                  <CheckCircle2 className="w-3 h-3" />
                  {matrixReport.totalStatesEvaluated.toLocaleString()}
                </span>
              </div>
              <div className="p-2 rounded bg-[#0B0F17] border border-slate-800">
                <span className="text-[10px] text-slate-500 block">Singularities</span>
                <span className={matrixReport.zeroSingularities ? 'text-emerald-400 font-semibold' : 'text-rose-400 font-semibold'}>
                  {matrixReport.nanCount} NaN · {matrixReport.divZeroCount} Div/0
                </span>
              </div>
              <div className="p-2 rounded bg-[#0B0F17] border border-slate-800">
                <span className="text-[10px] text-slate-500 block">Runtime</span>
                <span className="text-cyan-400 font-semibold">
                  {matrixReport.elapsedMs}ms ({matrixReport.usPerState}µs/st)
                </span>
              </div>
            </div>

            <div className="bg-[#0B0F17] border border-slate-800 rounded p-2.5 font-mono text-[10px] space-y-1">
              <div className="flex justify-between text-slate-400">
                <span>Profile: {matrixReport.profile}</span>
                <span>CRC32C: {matrixReport.crc32cHex}</span>
              </div>
              <div className="text-slate-500 truncate">
                SHA-256: {matrixReport.sha256Digest}
              </div>
            </div>

            {/* 9-Directive Exhaustive Distribution */}
            <div className="space-y-1.5">
              {sortedDistribution.map(({ directive, count }) => {
                const pct = ((count / matrixReport.totalStatesEvaluated) * 100).toFixed(2);
                return (
                  <div key={directive} className="space-y-1">
                    <div className="flex items-center justify-between font-mono text-[10px] tabular-nums">
                      <span className={DIRECTIVE_COLOR[directive]}>{directive}</span>
                      <span className="text-slate-300">
                        {count.toLocaleString()} ({pct}%)
                      </span>
                    </div>
                    <div className="w-full h-1 bg-slate-900 rounded-full overflow-hidden">
                      <div
                        className="h-full bg-cyan-500/80"
                        style={{ width: `${Math.max(1, (count / matrixReport.totalStatesEvaluated) * 100)}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
