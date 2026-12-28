import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import type {
  ComplianceStatusReport,
  IsmBaselineProfile,
  IsmBaselineSummary,
  IsmDeltaControlStatus,
} from '../src/types/triad.js';
import { ISM_BASELINE_LABEL } from '../src/lib/triadApiCliSpec.js';
import type { KeyProviderHealth } from './types.js';

export interface ParsedOscalProfile {
  summary: IsmBaselineSummary;
  controls: string[];
  controlSet: Set<string>;
}

export interface LoadedIsmBaselines {
  secret: ParsedOscalProfile;
  topSecret: ParsedOscalProfile;
  secretOnlyControls: string[];
  topSecretOnlyControls: string[];
}

export const EXPECTED_SECRET_CONTROL_COUNT = 1141;
export const EXPECTED_TOP_SECRET_CONTROL_COUNT = 1150;

export const SECRET_OSCAL_REL_PATH = path.join(
  'compliance',
  'oscal',
  'ISM_SECRET-baseline_profile_1890dea0.yaml'
);
export const TOP_SECRET_OSCAL_REL_PATH = path.join(
  'compliance',
  'oscal',
  'ISM_TOP_SECRET-baseline_profile_69dcca16.yaml'
);

export function parseOscalProfileYaml(
  filePath: string,
  profileName: 'ISM_SECRET' | 'ISM_TOP_SECRET',
  expectedCount?: number
): ParsedOscalProfile {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`ISM compliance fail-closed: missing OSCAL baseline file '${resolved}'.`);
  }
  const raw = fs.readFileSync(resolved, 'utf8');
  const fileSha256 = crypto.createHash('sha256').update(raw).digest('hex');

  const extractMeta = (field: string): string => {
    const match = raw.match(new RegExp(`^\\s*${field}:\\s*["']?([^"'\\r\\n]+)["']?\\s*$`, 'm'));
    return match ? match[1].trim() : '';
  };

  const title = extractMeta('title') || profileName;
  const version = extractMeta('version') || '2026.09.4';
  const oscalVersion = extractMeta('oscal-version') || '1.1.2';
  const published = extractMeta('published') || '';

  const controls: string[] = [];
  const controlSet = new Set<string>();
  let inWithIds = false;

  for (const rawLine of raw.split(/\r?\n/)) {
    if (/^\s*-\s+with-ids:\s*$/.test(rawLine) || /^\s*with-ids:\s*$/.test(rawLine)) {
      inWithIds = true;
      continue;
    }
    if (!inWithIds) continue;

    const itemMatch = rawLine.match(/^\s*-\s+(ism-(?:principle-[a-z]+-\d+|\d+))\s*$/);
    if (itemMatch) {
      const controlId = itemMatch[1];
      if (!controlSet.has(controlId)) {
        controlSet.add(controlId);
        controls.push(controlId);
      }
      continue;
    }

    // Stop if we exit the with-ids list into another top-level YAML section
    if (/^\S/.test(rawLine) && rawLine.trim().length > 0 && !rawLine.trim().startsWith('#')) {
      inWithIds = false;
    }
  }

  if (expectedCount !== undefined && controls.length !== expectedCount) {
    throw new Error(
      `ISM compliance fail-closed: expected ${expectedCount} controls in ${profileName} (${resolved}), parsed ${controls.length}.`
    );
  }

  const principleCount = controls.filter((c) => c.startsWith('ism-principle-')).length;
  const numberedCount = controls.filter((c) => /^ism-\d+$/.test(c)).length;

  return {
    summary: {
      profileName,
      title,
      version,
      oscalVersion,
      published,
      totalControls: controls.length,
      principleCount,
      numberedCount,
      fileSha256,
    },
    controls,
    controlSet,
  };
}

let cachedBaselines: LoadedIsmBaselines | null = null;

export function loadIsmBaselines(rootDir: string = process.cwd()): LoadedIsmBaselines {
  if (cachedBaselines && rootDir === process.cwd()) {
    return cachedBaselines;
  }

  const secret = parseOscalProfileYaml(
    path.resolve(rootDir, SECRET_OSCAL_REL_PATH),
    'ISM_SECRET',
    EXPECTED_SECRET_CONTROL_COUNT
  );
  const topSecret = parseOscalProfileYaml(
    path.resolve(rootDir, TOP_SECRET_OSCAL_REL_PATH),
    'ISM_TOP_SECRET',
    EXPECTED_TOP_SECRET_CONTROL_COUNT
  );

  const secretOnlyControls = secret.controls.filter((id) => !topSecret.controlSet.has(id));
  const topSecretOnlyControls = topSecret.controls.filter((id) => !secret.controlSet.has(id));

  const loaded: LoadedIsmBaselines = {
    secret,
    topSecret,
    secretOnlyControls,
    topSecretOnlyControls,
  };

  if (rootDir === process.cwd()) {
    cachedBaselines = loaded;
  }
  return loaded;
}

export function getDecember2026DeltaControls(): IsmDeltaControlStatus[] {
  return [
    {
      controlId: 'ISM-2169',
      status: 'ENFORCED',
      summary:
        'AI applications explicitly configured NOT to consent to organizational data being used for training, fine-tuning, or improving underlying AI models.',
      evidence:
        'Removed @google/genai, GEMINI_API_KEY, and .aistudio/ prototype hooks; local deterministic triad-core & SEKED governance only.',
    },
    {
      controlId: 'ISM-1559',
      status: 'ENFORCED',
      summary: 'Minimum password length increased (enforced >= 12 characters / 80-bit+ CSPRNG entropy for operator passcodes).',
      evidence:
        'server/auth.ts MIN_PASSCODE_LENGTH=12 + salted scrypt (N>=16384) + auth_lockout backoff.',
    },
    {
      controlId: 'ISM-1873',
      status: 'OPERATIONAL_PREREQ',
      summary: 'Phishing-resistant MFA (FIDO2/WebAuthn hardware tokens) required for SECRET/TOP SECRET operator access.',
      evidence:
        'Mandatory organizational IdP / FIDO2 hardware-token reverse-proxy enforcement documented in docs/ISM_2026_12_COMPLIANCE_MATRIX.md.',
    },
    {
      controlId: 'ISM-1874',
      status: 'OPERATIONAL_PREREQ',
      summary: 'Phishing-resistant MFA enforced for privileged administrative and remote sessions.',
      evidence:
        'Bearer session layer paired with mandatory FIDO2/IdP MFA gateway for SECRET/TOP SECRET deployments.',
    },
    {
      controlId: 'ISM-1870',
      status: 'RESCINDED_SUPERSEDED',
      summary: 'Rescinded in ACSC ISM 2026-12 in favor of application control covering all filesystem locations by default.',
      evidence:
        'Tracked as rescinded/superseded in compliance matrix; host OS application control (WDAC/SELinux/IMA) required on deployment host.',
    },
    {
      controlId: 'ISM-1871',
      status: 'RESCINDED_SUPERSEDED',
      summary: 'Rescinded in ACSC ISM 2026-12 in favor of comprehensive filesystem application control.',
      evidence:
        'Tracked as rescinded/superseded in compliance matrix; host application control enforced operationally.',
    },
    {
      controlId: 'ISM-1807',
      status: 'OPERATIONAL_PREREQ',
      summary: 'At-least-daily automated asset discovery across internal and external perspectives.',
      evidence:
        'Mapped to SecOps daily asset inventory schedule + /api/onboard/preflight & /api/compliance/status posture endpoints.',
    },
    {
      controlId: 'ISM-2170',
      status: 'OPERATIONAL_PREREQ',
      summary: 'Daily attack-path analysis and dependency exposure evaluation.',
      evidence:
        'Mapped to SecOps daily attack-path cadence + automated dependency/binary hygiene checks (npm/cargo/govulncheck).',
    },
    {
      controlId: 'ISM-2205',
      status: 'OPERATIONAL_PREREQ',
      summary: 'Criticality and exploitation-based vulnerability remediation SLA framework.',
      evidence:
        'Mapped to SecOps remediation SLA policy in docs/ISM_2026_12_COMPLIANCE_MATRIX.md.',
    },
  ];
}

export function getIsmControlsForProfile(profile: IsmBaselineProfile): string[] {
  const base = [
    'ism-principle-gov-01',
    'ism-principle-ide-01',
    'ism-principle-pro-01',
    'ism-principle-det-01',
    'ism-1997',
    'ism-2169',
    'ism-1559',
  ];
  if (profile === 'ISM_SECRET') {
    return [
      ...base,
      'ism-principle-pro-16',
      'ism-principle-res-01',
      'ism-1998',
      'ism-1617',
      'ism-1873',
      'ism-1807',
    ];
  }
  if (profile === 'ISM_TOP_SECRET') {
    return [
      ...base,
      'ism-principle-pro-16',
      'ism-principle-pro-20',
      'ism-principle-res-01',
      'ism-principle-rec-01',
      'ism-1998',
      'ism-1999',
      'ism-2004',
      'ism-1617',
      'ism-1873',
      'ism-1874',
      'ism-2170',
      'ism-2205',
    ];
  }
  return base;
}

export function getComplianceStatus(
  activeProfile: IsmBaselineProfile,
  kmsHealth: KeyProviderHealth,
  redisReady: boolean,
  coreReady: boolean,
  auditChainValid = true
): ComplianceStatusReport {
  const loaded = loadIsmBaselines();
  return {
    activeProfile,
    baselineLabel: ISM_BASELINE_LABEL,
    oscalSecret: loaded.secret.summary,
    oscalTopSecret: loaded.topSecret.summary,
    profileDelta: {
      secretOnlyCount: loaded.secretOnlyControls.length,
      topSecretOnlyCount: loaded.topSecretOnlyControls.length,
      secretOnlyControls: loaded.secretOnlyControls,
      topSecretOnlyControls: loaded.topSecretOnlyControls,
    },
    december2026Delta: getDecember2026DeltaControls(),
    readiness: {
      kmsReady: kmsHealth.ready,
      fipsOrHsmBacked: kmsHealth.fipsOrHsmBacked,
      redisReady,
      coreReady,
      auditChainValid,
    },
    evaluatedAt: new Date().toISOString(),
  };
}
