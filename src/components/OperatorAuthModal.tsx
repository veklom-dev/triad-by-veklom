import React, { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  Eye,
  EyeOff,
  KeyRound,
  LogOut,
  RefreshCw,
  ShieldCheck,
  X,
} from 'lucide-react';
import type { OperatorAuthStatus } from '../types/triad';

interface OperatorAuthModalProps {
  isOpen: boolean;
  onClose: () => void;
  authStatus: OperatorAuthStatus;
  authToken: string | null;
  onAuthenticated: (token: string, nextStatus: OperatorAuthStatus) => void;
  onLoggedOut: () => void;
}

const MFA_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const MFA_LETTERS = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const MFA_DIGITS = '23456789';

function randomChar(charset: string): string {
  const limit = Math.floor(256 / charset.length) * charset.length;
  const buf = new Uint8Array(1);
  while (true) {
    window.crypto.getRandomValues(buf);
    if (buf[0] < limit) {
      return charset[buf[0] % charset.length];
    }
  }
}

function generateMfaPasscode(): string {
  const chars: string[] = [];
  for (let i = 0; i < 16; i++) {
    chars.push(randomChar(MFA_ALPHABET));
  }
  // Guarantee at least 2 letters and 2 digits for server policy compliance
  if (!/[A-Z]/.test(chars.join(''))) {
    chars[0] = randomChar(MFA_LETTERS);
    chars[5] = randomChar(MFA_LETTERS);
  }
  if (!/[0-9]/.test(chars.join(''))) {
    chars[3] = randomChar(MFA_DIGITS);
    chars[12] = randomChar(MFA_DIGITS);
  }
  return [
    chars.slice(0, 4).join(''),
    chars.slice(4, 8).join(''),
    chars.slice(8, 12).join(''),
    chars.slice(12, 16).join(''),
  ].join('-');
}

export const OperatorAuthModal: React.FC<OperatorAuthModalProps> = ({
  isOpen,
  onClose,
  authStatus,
  authToken,
  onAuthenticated,
  onLoggedOut,
}) => {
  const [operatorId, setOperatorId] = useState('operator-admin');
  const [setupMethod, setSetupMethod] = useState<'auto' | 'custom'>('auto');
  const [generatedKey, setGeneratedKey] = useState<string>(() => generateMfaPasscode());
  const [revealKey, setRevealKey] = useState(true);
  const [keySavedConfirmed, setKeySavedConfirmed] = useState(false);
  const [copiedKey, setCopiedKey] = useState(false);

  const [passcode, setPasscode] = useState('');
  const [confirmPasscode, setConfirmPasscode] = useState('');
  const [showSignInPasscode, setShowSignInPasscode] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const isSetupMode = !authStatus.configured && !authStatus.envManaged;

  useEffect(() => {
    if (isOpen && isSetupMode) {
      setGeneratedKey(generateMfaPasscode());
      setKeySavedConfirmed(false);
      setCopiedKey(false);
      setErrorMsg(null);
    }
  }, [isOpen, isSetupMode]);

  if (!isOpen) return null;

  const activeSetupPasscode = setupMethod === 'auto' ? generatedKey : passcode;
  const hasMinLen = activeSetupPasscode.length >= 12;
  const hasLetter = /[a-zA-Z]/.test(activeSetupPasscode);
  const hasNumOrSym = /[0-9!@#$%^&*_\-+=.?]/.test(activeSetupPasscode);
  const customMatches = setupMethod === 'custom' ? passcode === confirmPasscode && passcode.length > 0 : true;

  const handleRegenerate = () => {
    setGeneratedKey(generateMfaPasscode());
    setKeySavedConfirmed(false);
    setCopiedKey(false);
    setErrorMsg(null);
  };

  const handleCopyGenerated = async () => {
    try {
      await navigator.clipboard.writeText(generatedKey);
      setCopiedKey(true);
      setKeySavedConfirmed(true);
      setTimeout(() => setCopiedKey(false), 2000);
    } catch {
      setErrorMsg('Clipboard access unavailable. Select and copy the key manually.');
    }
  };

  const handleDownloadKeyFile = () => {
    const content = [
      'Triad by Veklom — Operator Security Credential',
      `Operator ID: ${operatorId.trim() || 'operator-admin'}`,
      `Enrollment Passcode: ${generatedKey}`,
      `Generated (UTC): ${new Date().toISOString()}`,
      '',
      'Store this credential in your password manager or secrets vault.',
      'This key cannot be retrieved from the server once activated.',
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `triad-${(operatorId.trim() || 'operator').replace(/[^a-zA-Z0-9_-]/g, '_')}-credential.txt`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    setKeySavedConfirmed(true);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);

    if (isSetupMode) {
      if (setupMethod === 'auto' && !keySavedConfirmed) {
        setErrorMsg('Copy, download, or confirm you have saved the generated passcode before activating.');
        return;
      }
      if (setupMethod === 'custom') {
        if (!hasMinLen || !hasLetter || !hasNumOrSym) {
          setErrorMsg('Passcode must be at least 12 characters (ACSC ISM-1559) and include letters plus a number or symbol.');
          return;
        }
        if (passcode !== confirmPasscode) {
          setErrorMsg('Passcodes do not match.');
          return;
        }
      }
    }

    const submittedPasscode = isSetupMode ? activeSetupPasscode : passcode;

    setSubmitting(true);
    try {
      const endpoint = isSetupMode ? '/api/auth/setup' : '/api/auth/login';
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ operatorId, passcode: submittedPasscode }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error || 'Authentication failed.');
      } else {
        setPasscode('');
        setConfirmPasscode('');
        setGeneratedKey('');
        setKeySavedConfirmed(false);
        onAuthenticated(data.token, data.status);
        onClose();
      }
    } catch {
      setErrorMsg('Unable to reach authentication service.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSignOut = async () => {
    setSubmitting(true);
    try {
      if (authToken) {
        await fetch('/api/auth/logout', {
          method: 'POST',
          headers: { Authorization: `Bearer ${authToken}` },
        });
      }
      onLoggedOut();
      onClose();
    } catch {
      onLoggedOut();
      onClose();
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="operator-auth-title"
    >
      <div className="w-full max-w-md bg-[#0B0F17] border border-slate-800 rounded-xl shadow-2xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-4 h-4 text-cyan-400" />
            <h2 id="operator-auth-title" className="font-display text-sm font-semibold text-white">
              {authStatus.authenticated
                ? 'Operator Session'
                : isSetupMode
                  ? 'Operator Credential Setup'
                  : 'Operator Sign-In'}
            </h2>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer"
            aria-label="Close Operator Auth Modal"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 space-y-5">
          {authStatus.authenticated ? (
            <div className="space-y-4">
              <div className="bg-[#070A0F] border border-slate-800 rounded-lg divide-y divide-slate-800/80 text-xs">
                <div className="px-3.5 py-2.5 flex items-center justify-between">
                  <span className="text-slate-400">Operator Identity</span>
                  <span className="font-mono text-emerald-400 font-semibold">
                    {authStatus.operatorId || 'operator-admin'}
                  </span>
                </div>
                <div className="px-3.5 py-2.5 flex items-center justify-between">
                  <span className="text-slate-400">Credential Store</span>
                  <span className="font-mono text-slate-200">
                    {authStatus.envManaged ? 'Environment Secret' : 'Salted scrypt Hash'}
                  </span>
                </div>
                <div className="px-3.5 py-2.5 flex items-center justify-between">
                  <span className="text-slate-400">Session Storage</span>
                  <span className="font-mono text-slate-200">Memory-Only Bearer</span>
                </div>
                <div className="px-3.5 py-2.5 flex items-center justify-between">
                  <span className="text-slate-400">Privileged Scope</span>
                  <span className="font-mono text-cyan-400">Locks · MCP · Audit Gate</span>
                </div>
              </div>
              <button
                onClick={handleSignOut}
                disabled={submitting}
                className="w-full py-2.5 px-4 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-rose-300 flex items-center justify-center gap-2 transition-colors cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>Revoke Token & Sign Out</span>
              </button>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="space-y-4">
              <p className="text-xs text-slate-400 leading-relaxed">
                {isSetupMode
                  ? 'Initialize the primary operator credential to authorize lock evictions, state-changing MCP tools, and human-in-the-loop audit approvals.'
                  : 'Enter your operator ID and passcode to open a signed Bearer session.'}
              </p>

              {/* Operator ID */}
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300 block">
                  Operator ID
                </label>
                <input
                  type="text"
                  value={operatorId}
                  onChange={(e) => setOperatorId(e.target.value)}
                  required
                  autoComplete="username"
                  className="w-full bg-[#070A0F] border border-slate-800 rounded-lg px-3 py-2 font-mono text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </div>

              {/* Setup Mode Selector: Auto-Generated MFA vs Custom */}
              {isSetupMode ? (
                <div className="space-y-3.5">
                  <div className="grid grid-cols-2 gap-1 p-1 bg-[#070A0F] border border-slate-800 rounded-lg">
                    <button
                      type="button"
                      onClick={() => {
                        setSetupMethod('auto');
                        setErrorMsg(null);
                      }}
                      className={`py-1.5 px-2.5 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                        setupMethod === 'auto'
                          ? 'bg-cyan-500 text-slate-950 font-semibold'
                          : 'text-slate-400 hover:text-slate-100'
                      }`}
                    >
                      Auto-Generated Key
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setSetupMethod('custom');
                        setErrorMsg(null);
                      }}
                      className={`py-1.5 px-2.5 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                        setupMethod === 'custom'
                          ? 'bg-cyan-500 text-slate-950 font-semibold'
                          : 'text-slate-400 hover:text-slate-100'
                      }`}
                    >
                      Custom Passcode
                    </button>
                  </div>

                  {setupMethod === 'auto' ? (
                    <div className="space-y-3">
                      <div className="bg-[#070A0F] border border-slate-800 rounded-lg p-3.5 space-y-3">
                        <div className="flex items-center justify-between">
                          <span className="text-[11px] font-medium text-slate-300">
                            Generated MFA Enrollment Key
                          </span>
                          <span className="font-mono text-[10px] text-emerald-400 tabular-nums">
                            80-bit CSPRNG
                          </span>
                        </div>

                        <div className="flex items-center justify-between gap-2 bg-[#0B0F17] border border-slate-800 rounded-md px-3 py-2.5">
                          <code className="font-mono text-sm tracking-wider text-cyan-300 select-all tabular-nums">
                            {revealKey ? generatedKey : '••••-••••-••••-••••'}
                          </code>
                          <button
                            type="button"
                            onClick={() => setRevealKey((r) => !r)}
                            className="p-1 text-slate-400 hover:text-white cursor-pointer"
                            aria-label={revealKey ? 'Hide generated key' : 'Reveal generated key'}
                          >
                            {revealKey ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                          </button>
                        </div>

                        <div className="grid grid-cols-3 gap-2">
                          <button
                            type="button"
                            onClick={handleCopyGenerated}
                            className="py-1.5 px-2.5 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-medium text-slate-100 flex items-center justify-center gap-1.5 cursor-pointer"
                          >
                            {copiedKey ? (
                              <>
                                <Check className="w-3.5 h-3.5 text-emerald-400" />
                                <span className="text-emerald-300">Copied</span>
                              </>
                            ) : (
                              <>
                                <Copy className="w-3.5 h-3.5" />
                                <span>Copy Key</span>
                              </>
                            )}
                          </button>
                          <button
                            type="button"
                            onClick={handleDownloadKeyFile}
                            className="py-1.5 px-2.5 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-medium text-slate-100 flex items-center justify-center gap-1.5 cursor-pointer"
                          >
                            <Download className="w-3.5 h-3.5" />
                            <span>Save .txt</span>
                          </button>
                          <button
                            type="button"
                            onClick={handleRegenerate}
                            className="py-1.5 px-2.5 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[11px] font-medium text-slate-300 flex items-center justify-center gap-1.5 cursor-pointer"
                          >
                            <RefreshCw className="w-3.5 h-3.5" />
                            <span>New Key</span>
                          </button>
                        </div>
                      </div>

                      <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer select-none">
                        <input
                          type="checkbox"
                          checked={keySavedConfirmed}
                          onChange={(e) => {
                            setKeySavedConfirmed(e.target.checked);
                            setErrorMsg(null);
                          }}
                          className="mt-0.5 rounded border-slate-700 bg-[#070A0F] accent-cyan-500 cursor-pointer"
                        />
                        <span className="leading-snug text-slate-400">
                          I have saved this enrollment key. For security, only its salted scrypt hash is stored on the server.
                        </span>
                      </label>
                    </div>
                  ) : (
                    <div className="space-y-3">
                      <div className="space-y-1.5">
                        <label className="text-xs font-medium text-slate-300 block">
                          Custom Passcode
                        </label>
                        <div className="relative">
                          <KeyRound className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                          <input
                            type="password"
                            value={passcode}
                            onChange={(e) => setPasscode(e.target.value)}
                            placeholder="Min 12 chars (ACSC ISM-1559: letters + number/symbol)"
                            required
                            minLength={12}
                            autoComplete="new-password"
                            className="w-full bg-[#070A0F] border border-slate-800 rounded-lg pl-9 pr-3 py-2 font-mono text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                          />
                        </div>
                      </div>

                      <div className="space-y-1.5">
                        <label className="text-xs font-medium text-slate-300 block">
                          Confirm Passcode
                        </label>
                        <input
                          type="password"
                          value={confirmPasscode}
                          onChange={(e) => setConfirmPasscode(e.target.value)}
                          placeholder="Re-enter passcode"
                          required
                          minLength={12}
                          autoComplete="new-password"
                          className="w-full bg-[#070A0F] border border-slate-800 rounded-lg px-3 py-2 font-mono text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                        />
                      </div>

                      <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] text-slate-400">
                        <span className={hasMinLen ? 'text-emerald-400' : 'text-slate-500'}>
                          {hasMinLen ? '[ok]' : '[ ]'} 12+ chars (ISM-1559)
                        </span>
                        <span aria-hidden="true">·</span>
                        <span className={hasLetter ? 'text-emerald-400' : 'text-slate-500'}>
                          {hasLetter ? '[ok]' : '[ ]'} Letters
                        </span>
                        <span aria-hidden="true">·</span>
                        <span className={hasNumOrSym ? 'text-emerald-400' : 'text-slate-500'}>
                          {hasNumOrSym ? '[ok]' : '[ ]'} Number/Symbol
                        </span>
                        <span aria-hidden="true">·</span>
                        <span className={customMatches ? 'text-emerald-400' : 'text-slate-500'}>
                          {customMatches ? '[ok]' : '[ ]'} Match
                        </span>
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300 block">
                    Operator Passcode or Enrollment Key
                  </label>
                  <div className="relative">
                    <KeyRound className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      type={showSignInPasscode ? 'text' : 'password'}
                      value={passcode}
                      onChange={(e) => setPasscode(e.target.value)}
                      placeholder="Enter passcode or XXXX-XXXX-XXXX-XXXX"
                      required
                      autoComplete="current-password"
                      className="w-full bg-[#070A0F] border border-slate-800 rounded-lg pl-9 pr-9 py-2 font-mono text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                    />
                    <button
                      type="button"
                      onClick={() => setShowSignInPasscode((s) => !s)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white cursor-pointer"
                      aria-label={showSignInPasscode ? 'Hide passcode' : 'Show passcode'}
                    >
                      {showSignInPasscode ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>
              )}

              {errorMsg && <p className="text-xs text-rose-400">{errorMsg}</p>}

              <button
                type="submit"
                disabled={submitting || (isSetupMode && setupMethod === 'auto' && !keySavedConfirmed)}
                className="w-full py-2.5 px-4 bg-cyan-500 hover:bg-cyan-400 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 rounded-lg text-xs font-semibold transition-colors cursor-pointer"
              >
                {submitting
                  ? 'Authenticating...'
                  : isSetupMode
                    ? 'Activate Operator Credential'
                    : 'Sign In'}
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
};
