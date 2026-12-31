import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  KeyRound,
  RefreshCw,
  Shield,
  ShieldAlert,
  X,
} from 'lucide-react';
import { VeklomActivityCue } from '../kit/VeklomActivityCue';
import { ISM_BASELINE_LABEL } from '../lib/triadApiCliSpec';
import type {
  ComplianceStatusReport,
  LicenseState,
  LicenseStatus,
  OnboardingPreflightStatus,
} from '../types/triad';

interface LicenseModalProps {
  isOpen: boolean;
  onClose: () => void;
  currentLicense: LicenseState;
  authToken?: string | null;
  onRequireAuth?: () => void;
  onActivateLicense: (license: LicenseState) => void;
}

export const LicenseModal: React.FC<LicenseModalProps> = ({
  isOpen,
  onClose,
  currentLicense,
  authToken,
  onRequireAuth,
  onActivateLicense,
}) => {
  const [signedTokenInput, setSignedTokenInput] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [loadingStatus, setLoadingStatus] = useState(false);
  const [serverStatus, setServerStatus] = useState<LicenseStatus | null>(null);
  const [preflight, setPreflight] = useState<OnboardingPreflightStatus | null>(null);
  const [compliance, setCompliance] = useState<ComplianceStatusReport | null>(null);

  const fetchLiveOnboardingStatus = useCallback(async () => {
    setLoadingStatus(true);
    try {
      const [licRes, preRes, compRes] = await Promise.all([
        fetch('/api/license/status').catch(() => null),
        fetch('/api/onboard/preflight').catch(() => null),
        fetch('/api/compliance/status').catch(() => null),
      ]);

      if (licRes && licRes.ok) {
        const licData = (await licRes.json()) as LicenseStatus;
        setServerStatus(licData);
      }
      if (preRes) {
        const preData = (await preRes.json()) as OnboardingPreflightStatus;
        if (preData && typeof preData === 'object' && 'kms' in preData) {
          setPreflight(preData);
        }
      }
      if (compRes && compRes.ok) {
        const compData = (await compRes.json()) as ComplianceStatusReport;
        setCompliance(compData);
      }
    } finally {
      setLoadingStatus(false);
    }
  }, []);

  useEffect(() => {
    if (isOpen) {
      setErrorMsg(null);
      setSuccessMsg(null);
      fetchLiveOnboardingStatus();
    }
  }, [isOpen, fetchLiveOnboardingStatus]);

  if (!isOpen) return null;

  const validateAndApply = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = signedTokenInput.trim();
    if (!trimmed) {
      setErrorMsg('Paste a KMS-signed entitlement token to activate this deployment.');
      return;
    }

    setSubmitting(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (authToken) {
        headers.Authorization = `Bearer ${authToken}`;
      }
      const res = await fetch('/api/license/validate', {
        method: 'POST',
        headers,
        body: JSON.stringify({ signedToken: trimmed }),
      });
      const data = await res.json();
      if (res.status === 401) {
        setErrorMsg(
          data.error || 'Operator Bearer authentication is required to activate or modify license entitlements.'
        );
        onRequireAuth?.();
      } else if (!res.ok || !data.valid) {
        setErrorMsg(data.error || 'Signed entitlement token verification failed.');
      } else {
        onActivateLicense(data.license as LicenseState);
        setSignedTokenInput('');
        setSuccessMsg(`Entitlement activated: ${(data.license as LicenseState).label}`);
        await fetchLiveOnboardingStatus();
      }
    } catch {
      setErrorMsg('Unable to reach /api/license/validate.');
    } finally {
      setSubmitting(false);
    }
  };

  const activateFreeSandbox = async () => {
    setSubmitting(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const res = await fetch('/api/onboard/sandbox', { method: 'POST' });
      const data = await res.json();
      if (!res.ok || !data.valid) {
        setErrorMsg(data.error || 'Unable to activate Free Sandbox.');
      } else {
        onActivateLicense(data.license as LicenseState);
        setSuccessMsg(`Free Sandbox activated: ${(data.license as LicenseState).label}`);
        await fetchLiveOnboardingStatus();
      }
    } catch {
      setErrorMsg('Unable to reach /api/onboard/sandbox.');
    } finally {
      setSubmitting(false);
    }
  };

  const activeTier = serverStatus?.tier ?? currentLicense.tier;
  const activeLabel = serverStatus?.label ?? currentLicense.label;
  const activeFaces = serverStatus?.unlockedFaces ?? currentLicense.unlockedFaces;
  const activeMaxNodes = serverStatus?.maxNodes ?? currentLicense.maxNodes;
  const activeShards = serverStatus?.shardCount ?? currentLicense.shardCount;
  const isProvisioned = activeTier !== 'unprovisioned';

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="license-modal-title"
    >
      <div className="w-full max-w-2xl bg-[#0B0F17] border border-slate-800 rounded-xl shadow-2xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Shield className="w-4 h-4 text-cyan-400" />
            <h2 id="license-modal-title" className="font-display text-base font-semibold text-white">
              Onboarding, Signed Entitlement & ISM Readiness
            </h2>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={fetchLiveOnboardingStatus}
              disabled={loadingStatus}
              className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
              aria-label="Refresh onboarding preflight"
              title="Refresh preflight & compliance status"
            >
              {loadingStatus ? (
                <VeklomActivityCue kind="authority" condition="active" size={16} showCaption={false} />
              ) : (
                <RefreshCw className="w-4 h-4" />
              )}
            </button>
            <button
              type="button"
              onClick={onClose}
              className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
              aria-label="Close Entitlement Modal"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="p-6 space-y-5 max-h-[82vh] overflow-y-auto">
          {/* Active Server Entitlement Summary */}
          <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-4 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-300">Server Entitlement Status</span>
              <span
                className={`font-mono text-[11px] font-semibold ${
                  isProvisioned ? 'text-emerald-400' : 'text-amber-400'
                }`}
              >
                {isProvisioned ? `PROVISIONED · ${activeTier}` : 'UNPROVISIONED'}
              </span>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 font-mono text-[11px] tabular-nums">
              <div className="p-2 rounded bg-[#0B0F17] border border-slate-800">
                <span className="text-[10px] text-slate-500 block">Profile</span>
                <span className="text-white truncate block">{activeLabel}</span>
              </div>
              <div className="p-2 rounded bg-[#0B0F17] border border-slate-800">
                <span className="text-[10px] text-slate-500 block">Node Cap</span>
                <span className="text-cyan-400">{activeMaxNodes.toLocaleString()}</span>
              </div>
              <div className="p-2 rounded bg-[#0B0F17] border border-slate-800">
                <span className="text-[10px] text-slate-500 block">Redis Shards</span>
                <span className="text-cyan-400">{activeShards}</span>
              </div>
              <div className="p-2 rounded bg-[#0B0F17] border border-slate-800">
                <span className="text-[10px] text-slate-500 block">Unlocked Faces</span>
                <span className="text-emerald-400">{activeFaces.length}/5</span>
              </div>
            </div>
            {serverStatus?.tokenId && (
              <div className="font-mono text-[10px] text-slate-400 flex flex-wrap gap-x-4 gap-y-1 pt-1">
                <span>Token ID: {serverStatus.tokenId}</span>
                {serverStatus.issuer && <span>Issuer: {serverStatus.issuer}</span>}
                {serverStatus.expiresAt && <span>Expires: {serverStatus.expiresAt}</span>}
              </div>
            )}
          </div>

          {/* 1-Click Free Sandbox Activation (Zero Manual Token Friction) */}
          {!isProvisioned && (
            <div className="bg-cyan-950/25 border border-cyan-500/35 rounded-lg p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <div className="text-xs font-semibold text-cyan-200">
                  Instant Start · VEKLOM Sovereign Free Sandbox
                </div>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  Activate 24 nodes, 4 Redis shards, and all 5 live faces with 1 click — no manual token required.
                </p>
              </div>
              <button
                type="button"
                onClick={activateFreeSandbox}
                disabled={submitting}
                className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 rounded-lg text-xs font-semibold whitespace-nowrap cursor-pointer"
              >
                {submitting ? 'Activating...' : 'Start Free Sandbox (1-Click)'}
              </button>
            </div>
          )}

          {/* KMS-Signed Entitlement Token Activation Form */}
          <form onSubmit={validateAndApply} className="space-y-2.5">
            <label className="text-xs font-medium text-slate-300 block">
              Activate KMS-Signed Entitlement Token
            </label>
            <div className="flex flex-col sm:flex-row gap-2.5">
              <div className="relative flex-1">
                <KeyRound className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={signedTokenInput}
                  onChange={(e) => {
                    setSignedTokenInput(e.target.value);
                    setErrorMsg(null);
                  }}
                  placeholder="Paste <base64urlPayload>.<kmsSignature> entitlement token"
                  className="w-full bg-[#070A0F] border border-slate-800 rounded-lg pl-9 pr-3 py-2.5 font-mono text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </div>
              <button
                type="submit"
                disabled={submitting}
                className="px-4 py-2.5 bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 rounded-lg text-xs font-semibold whitespace-nowrap cursor-pointer"
              >
                {submitting ? 'Verifying...' : 'Activate Token'}
              </button>
            </div>
            <p className="text-[11px] text-slate-500">
              Verified via configured KMS provider (`TRIAD_LICENSE_VERIFY_KEY` HMAC-SHA256 or Ed25519 SPKI). Requires Operator Bearer auth once initial operator claim is configured.
            </p>
            {errorMsg && <p className="text-xs text-rose-400">{errorMsg}</p>}
            {successMsg && <p className="text-xs text-emerald-400">{successMsg}</p>}
          </form>

          {/* Live Onboarding Preflight (GET /api/onboard/preflight) */}
          <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-200">
                Live Onboarding Preflight (/api/onboard/preflight)
              </span>
              {preflight ? (
                <span
                  className={`font-mono text-[10px] font-semibold flex items-center gap-1 ${
                    preflight.ready ? 'text-emerald-400' : 'text-rose-400'
                  }`}
                >
                  {preflight.ready ? (
                    <CheckCircle2 className="w-3.5 h-3.5" />
                  ) : (
                    <ShieldAlert className="w-3.5 h-3.5" />
                  )}
                  {preflight.ready ? 'ALL SYSTEMS READY' : 'FAIL-CLOSED: PREREQUISITES MISSING'}
                </span>
              ) : (
                <span className="font-mono text-[10px] text-slate-500">Unavailable</span>
              )}
            </div>

            {preflight && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 font-mono text-[11px]">
                <div className="p-2.5 rounded bg-[#0B0F17] border border-slate-800 space-y-0.5">
                  <div className="flex items-center justify-between">
                    <span className="text-slate-400">KMS Provider</span>
                    <span className={preflight.kms.ready ? 'text-emerald-400' : 'text-rose-400'}>
                      {preflight.kms.provider} · {preflight.kms.ready ? 'READY' : 'FAILED'}
                    </span>
                  </div>
                  <div className="text-[10px] text-slate-500">
                    HSM/FIPS: {preflight.kms.fipsOrHsmBacked ? 'Yes' : 'Env KMS'}
                  </div>
                </div>

                <div className="p-2.5 rounded bg-[#0B0F17] border border-slate-800 space-y-0.5">
                  <div className="flex items-center justify-between">
                    <span className="text-slate-400">Redis Sharded Locks</span>
                    <span className={preflight.redis.ready ? 'text-emerald-400' : 'text-rose-400'}>
                      {preflight.redis.ready ? 'PING OK' : 'UNAVAILABLE (503)'}
                    </span>
                  </div>
                  {preflight.redis.error && (
                    <div className="text-[10px] text-rose-400 truncate">{preflight.redis.error}</div>
                  )}
                </div>

                <div className="p-2.5 rounded bg-[#0B0F17] border border-slate-800 space-y-0.5">
                  <div className="flex items-center justify-between">
                    <span className="text-slate-400">Rust triad-core IPC</span>
                    <span className={preflight.coreEngine.ready ? 'text-emerald-400' : 'text-rose-400'}>
                      {preflight.coreEngine.ready ? 'READY' : 'UNAVAILABLE (503)'}
                    </span>
                  </div>
                  {preflight.coreEngine.error && (
                    <div className="text-[10px] text-rose-400 truncate">
                      {preflight.coreEngine.error}
                    </div>
                  )}
                </div>

                <div className="p-2.5 rounded bg-[#0B0F17] border border-slate-800 space-y-0.5">
                  <div className="flex items-center justify-between">
                    <span className="text-slate-400">SQLite WAL</span>
                    <span className={preflight.sqlite.ready ? 'text-emerald-400' : 'text-rose-400'}>
                      v{preflight.sqlite.schemaVersion} · {preflight.sqlite.journalMode}
                    </span>
                  </div>
                  <div className="text-[10px] text-slate-500">
                    Auth: {preflight.operatorAuthConfigured ? 'Configured' : 'Unclaimed'}
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* Live ACSC ISM Dec 2026 Compliance Readiness */}
          <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-4 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-200">{ISM_BASELINE_LABEL}</span>
              {compliance && (
                <span className="font-mono text-[10px] text-cyan-400">
                  {compliance.activeProfile}
                </span>
              )}
            </div>
            {compliance ? (
              <div className="space-y-2 font-mono text-[11px]">
                <div className="grid grid-cols-2 gap-2">
                  <div className="p-2 rounded bg-[#0B0F17] border border-slate-800">
                    <span className="text-[10px] text-slate-500 block">SECRET OSCAL Profile</span>
                    <span className="text-slate-200">
                      {compliance.oscalSecret.totalControls.toLocaleString()} controls
                    </span>
                  </div>
                  <div className="p-2 rounded bg-[#0B0F17] border border-slate-800">
                    <span className="text-[10px] text-slate-500 block">TOP SECRET OSCAL Profile</span>
                    <span className="text-slate-200">
                      {compliance.oscalTopSecret.totalControls.toLocaleString()} controls
                    </span>
                  </div>
                </div>
                <div className="flex flex-wrap gap-3 text-[10px] pt-1">
                  <span className={compliance.readiness.kmsReady ? 'text-emerald-400' : 'text-rose-400'}>
                    KMS: {compliance.readiness.kmsReady ? 'OK' : 'FAIL'}
                  </span>
                  <span className={compliance.readiness.redisReady ? 'text-emerald-400' : 'text-rose-400'}>
                    Redis: {compliance.readiness.redisReady ? 'OK' : 'FAIL'}
                  </span>
                  <span className={compliance.readiness.coreReady ? 'text-emerald-400' : 'text-rose-400'}>
                    triad-core: {compliance.readiness.coreReady ? 'OK' : 'FAIL'}
                  </span>
                  <span className={compliance.readiness.auditChainValid ? 'text-emerald-400' : 'text-rose-400'}>
                    Audit Chain: {compliance.readiness.auditChainValid ? 'VERIFIED' : 'TAMPER'}
                  </span>
                </div>
              </div>
            ) : (
              <div className="flex items-center gap-2 text-xs text-slate-500">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                <span>Compliance status unavailable until backend daemon responds.</span>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
