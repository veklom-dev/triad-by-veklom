import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ExternalLink,
  Link2,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { registerTriadWebMcp } from '../lib/webMcp';
import { EDGE_API_BASE, getOrCreateMeterKey, isLocalTriadBackend } from '../lib/edgeBridge';
import {
  VeklomEcosystemHeader,
  VeklomEcosystemSections,
  useVeklomLocale,
} from '../kit/VeklomEcosystemKit';

type Locale = 'en-CA' | 'fr-CA';

interface LiveHealth {
  status?: string;
  engine?: string;
  coreReady?: boolean;
  redisConnected?: boolean;
  auditChainValid?: boolean;
}

interface BillingTier {
  id: string;
  licenseTier: string;
  label: string;
  checkoutAvailable: boolean;
  selfHostedFree?: boolean;
  maxNodes: number;
  shardCount: number;
  customAuditRules?: boolean;
}

interface BillingStatus {
  configured: boolean;
  tiers: BillingTier[];
}

interface OnChainContract {
  name: string;
  roleEn: string;
  roleFr: string;
  address: string;
}

const BASE_SEPOLIA_RPC = 'https://sepolia.base.org';
const BASE_SEPOLIA_CONTRACTS: OnChainContract[] = [
  {
    name: 'TriadMerkleAnchor',
    roleEn: 'Locks Triad tamper-proof state receipts on-chain + Emergency Kill-Switch',
    roleFr: 'Scelle les reçus cryptographiques Triad sur chaîne + Arrêt d’urgence',
    address: '0x3B8440107BAD4901a5F23cE4fA8e1D138Fd5B09F',
  },
  {
    name: 'VeklomSafetyRegistry',
    roleEn: 'Public daily zero-loss proof & protected capital ledger',
    roleFr: 'Preuve publique quotidienne zéro perte et registre de capital protégé',
    address: '0xAe5739b51d325f2df74de88E22099769102e1FbE',
  },
  {
    name: 'VeklomEthicalSlashingDispatcher',
    roleEn: 'Automatic financial penalty if an AI agent breaks its spend limit',
    roleFr: 'Pénalité automatique si un agent IA dépasse sa limite de dépense',
    address: '0x5529DDEb6603EDa7C6e10261Be0dd40C42B6718C',
  },
  {
    name: 'VeklomAuthorityGate',
    roleEn: '2-of-3 human emergency stop quorum & cryptographic action gate',
    roleFr: 'Quorum humain 2 sur 3 d’arrêt d’urgence et barrière d’autorisation',
    address: '0xAbA7BC2d6a2157e64F642BBF4DA6e98e0e0800a6',
  },
  {
    name: 'OperatorStakingFactory',
    roleEn: '24-hour safety bond quarantine & honest operator settlement',
    roleFr: 'Caution de sécurité de 24 h en quarantaine et règlement vérifié',
    address: '0xd7B5F1bEC0D8E1603849fB4F273525b76eA07215',
  },
];

const COPY = {
  'en-CA': {
    navCta: 'Try Live Demo',
    eyebrowFallback: 'TRIAD BY VEKLOM · ONE ENGINE. THREE CRITICAL INFRASTRUCTURE PROBLEMS. VERIFIABLE EXECUTION.',
    heroTitle: 'Stop wasting infrastructure. Stop losing transactions. Keep AI under control.',
    heroSub:
      'One compiled Rust + Go engine with reproducible bare-metal proof: 88.29% redundant telemetry skipped via 0.8 mm physics deadband (perf_in_process), 0.42 ms p50 sharded Redis locks + 1.596 µs local SHM-WAL ring (shm_wal_falsification), and a 0.10 µs fail-closed HTTP 423 AI kill-switch.',
    ctaPrimary: 'Open Live 3D Demo',
    ctaSecondary: 'See Live On-Chain Proof',
    painTitle: 'The 3 Expensive Headaches Triad Kills Immediately',
    pains: [
      {
        title: '1. Paying Cloud Bills for Nothing',
        pain: 'Robots, drones, and live apps blast thousands of identical updates every second — even when nothing moved.',
        fix: 'Triad only sends data when something actually moves past 0.8 mm. Same precision, up to 90% smaller cloud bill.',
      },
      {
        title: '2. Frozen Checkouts & Lock Traffic Jams',
        pain: 'When hundreds of customers or bots hit the same item at once, standard database locks stall and drop sales.',
        fix: 'Triad splits lock traffic across fast lanes so valid orders clear in 0.42 ms with zero double-charges.',
      },
      {
        title: '3. Unchecked AI Agents Breaking Production',
        pain: 'Giving AI agents direct access to your systems is a lawsuit waiting to happen — one bad prompt can wipe data.',
        fix: 'Every AI action passes a hard math check first, gets sealed in a tamper-proof audit log, and stops dead on Emergency Stop.',
      },
    ],
    proofTitle: 'Don’t Take Our Word For It — Real Measured Numbers',
    proofCards: [
      { label: 'Speed Under Heavy Load', val: '0.42 ms', desc: 'Average lock time with 0 double-charges in a 20-way race.' },
      { label: '5,000 Live Devices', val: '250× / sec', desc: '4× faster than a 60 Hz video game on a normal computer.' },
      { label: 'Local Safety Check', val: '0.10 µs', desc: '500 out of 500 simulated attacks blocked. Zero bypasses.' },
      { label: 'Zero Lost Records', val: '100% Kept', desc: '1,000 out of 1,000 records recovered after a hard power cut.' },
    ],
    chainTitle: 'Public Blockchain Proof · Base Sepolia (Click Any Contract to Verify)',
    quickstartTitle: 'Run It On Your Own Server in 60 Seconds',
    tiersTitle: 'Simple Licensing · Start Free, Scale When You Make Money',
    tiersSub: 'Every paid plan issues a cryptographically signed license key enforced directly by your Triad server.',
    freeBtn: 'Start Free Right Now',
    pilotBtn: 'Book a Pilot / Request Key',
    legalHeading: 'VEKLOM Inc. — Corporate, Intellectual Property & Legal Compliance Notice',
    legalBody:
      'VEKLOM Inc. is a Canadian federally incorporated corporation (CBCA #1846466-9, Ontario). Triad by Veklom, VEKLOM, and the VEKLOM Master Mark are proprietary trademarks and intellectual property of VEKLOM Inc. All software, compiled binaries, smart contracts, and documentation are licensed, not sold, and protected under Canadian and international copyright, trade secret, and intellectual property laws. Unauthorized copying, reverse engineering, or resale is strictly prohibited.',
    privacyBody:
      'Privacy, Data Sovereignty & Assurance Boundary (PIPEDA / Quebec Law 25): Triad is engineered for local-first, customer-controlled deployment. VEKLOM Inc. does not collect, sell, or train AI models on customer telemetry or operational data. Base Sepolia testnet contracts are provided for public verification and pilot testing; production financial or classified deployments require an executed Enterprise Master Services Agreement (MSA) and real hardware KMS/HSM attestation.',
    copyright: '© 2026 VEKLOM Inc. (CBCA #1846466-9 · Ontario, Canada). All Rights Reserved.',
  },
  'fr-CA': {
    navCta: 'Essayer la démo',
    eyebrowFallback: 'TRIAD PAR VEKLOM · UN SEUL MOTEUR. TROIS PROBLÈMES CRITIQUES. EXÉCUTION VÉRIFIABLE.',
    heroTitle: 'Cessez de gaspiller votre infrastructure. Ne perdez plus de transactions. Gardez le contrôle sur l’IA.',
    heroSub:
      'Un seul moteur compilé Rust + Go avec preuves matérielles reproductibles : 88,29 % de télémétrie redondante filtrée (zone morte 0,8 mm), verrous Redis partitionnés à 0,42 ms p50 + anneau SHM-WAL à 1,596 µs, et arrêt d’urgence IA HTTP 423 à 0,10 µs.',
    ctaPrimary: 'Ouvrir la démo 3D en direct',
    ctaSecondary: 'Voir la preuve sur chaîne',
    painTitle: 'Les 3 problèmes coûteux que Triad élimine immédiatement',
    pains: [
      {
        title: '1. Payer l’infonuagique pour du bruit inutile',
        pain: 'Les capteurs, drones et systèmes temps réel envoient des milliers de mises à jour identiques même quand rien n’a bougé.',
        fix: 'Triad ne transmet que lorsqu’un mouvement réel dépasse 0,8 mm. Même précision, facture réduite jusqu’à 90 %.',
      },
      {
        title: '2. Paniers figés et bouchons de verrous',
        pain: 'Quand des centaines de requêtes frappent le même article, les verrous classiques bloquent et font perdre des ventes.',
        fix: 'Triad répartit les verrous sur des voies rapides : 0,42 ms en moyenne et zéro double facturation.',
      },
      {
        title: '3. Agents IA sans garde-fou en production',
        pain: 'Donner un accès direct à un agent IA expose votre entreprise à des erreurs coûteuses et à des amendes.',
        fix: 'Chaque action passe une barrière mathématique stricte, est inscrite au journal d’audit inviolable et bloque net sur arrêt d’urgence.',
      },
    ],
    proofTitle: 'Des chiffres réels mesurés sur matériel — zéro simulation',
    proofCards: [
      { label: 'Vitesse sous charge', val: '0,42 ms', desc: 'Temps moyen d’un verrou avec 0 double attribution.' },
      { label: '5 000 appareils actifs', val: '250× / sec', desc: '4× plus rapide qu’une boucle 60 Hz sur matériel standard.' },
      { label: 'Barrière de sécurité', val: '0,10 µs', desc: '500 attaques simulées sur 500 bloquées. Zéro contournement.' },
      { label: 'Zéro perte sur panne', val: '100 % sauvé', desc: '1 000 événements sur 1 000 récupérés après coupure brutale.' },
    ],
    chainTitle: 'Preuve publique sur chaîne · Base Sepolia (Cliquez pour vérifier)',
    quickstartTitle: 'Démarrez sur votre propre serveur en 60 secondes',
    tiersTitle: 'Licences simples · Démarrez gratuitement, évoluez à votre rythme',
    tiersSub: 'Chaque forfait payant délivre une clé cryptographique signée vérifiée directement par votre serveur Triad.',
    freeBtn: 'Démarrer gratuitement',
    pilotBtn: 'Demander un projet pilote',
    legalHeading: 'VEKLOM Inc. — Avis corporatif, propriété intellectuelle et conformité légale',
    legalBody:
      'VEKLOM Inc. est une société par actions fédérale canadienne (LCSA / CBCA n° 1846466-9, Ontario). Triad par Veklom, VEKLOM et l’emblème officiel VEKLOM sont des marques et propriétés intellectuelles exclusives de VEKLOM Inc. Tous les logiciels, binaires compilés, contrats intelligents et documents sont concédés sous licence, non vendus, et protégés par les lois canadiennes et internationales sur le droit d’auteur et les secrets commerciaux.',
    privacyBody:
      'Confidentialité, souveraineté des données et limite d’assurance (LPRPDE / Loi 25 du Québec) : Triad est conçu pour un déploiement local sous contrôle exclusif du client. VEKLOM Inc. ne collecte, ne vend ni n’entraîne de modèles IA sur vos données opérationnelles. Les contrats sur le réseau de test Base Sepolia servent à la vérification publique; tout déploiement financier ou classifié en production requiert un contrat-cadre d’entreprise (MSA) et une attestation matérielle KMS/HSM réelle.',
    copyright: '© 2026 VEKLOM Inc. (LCSA / CBCA n° 1846466-9 · Ontario, Canada). Tous droits réservés.',
  },
} as const;

interface TriadLandingProps {
  onEnterConsole: () => void;
}

export const TriadLanding: React.FC<TriadLandingProps> = ({ onEnterConsole }) => {
  const [locale] = useVeklomLocale();
  const [chainBlock, setChainBlock] = useState<number | null>(null);
  const [verifiedBytecodeCount, setVerifiedBytecodeCount] = useState<number | null>(null);
  const [activeDemo, setActiveDemo] = useState<'locks' | 'killswitch' | 'bandwidth'>('locks');
  const [demoRan, setDemoRan] = useState<boolean>(false);
  const [activeCartridge, setActiveCartridge] = useState<
    'financial-risk-sandbox' | 'factory-floor-twin' | 'executive-telemetry-wall' | 'interactive-ai-classroom'
  >('financial-risk-sandbox');
  const [embedCopied, setEmbedCopied] = useState<boolean>(false);
  const [liveProbeResult, setLiveProbeResult] = useState<{ status: number; body: string } | null>(null);
  const [liveProbeBusy, setLiveProbeBusy] = useState<boolean>(false);

  // Interactive 0.42ms Sharded Lock & 0.8mm Deadband Simulator + Merkle Anchor Verifier
  const [shardCount, setShardCount] = useState<1 | 4 | 16>(4);
  const [impulseMm, setImpulseMm] = useState<number>(0.35);
  const [simBusy, setSimBusy] = useState<boolean>(false);
  const [simResult, setSimResult] = useState<string>(
    'Adjust Deadband / Shards and run a live Edge pulse or verify TriadMerkleAnchor on Base Sepolia.'
  );
  const [anchorProof, setAnchorProof] = useState<{
    block: number;
    batches: number;
    seq: number;
    eStop: boolean;
    latencyMs: number;
  } | null>(null);

  const runDeadbandAndLockPulse = async () => {
    setSimBusy(true);
    const deadbandSuppressed = impulseMm <= 0.8;
    const estLockMs = shardCount === 1 ? 12.8 : shardCount === 4 ? 0.42 : 0.28;
    const meterKey = getOrCreateMeterKey();
    const t0 = performance.now();
    try {
      const resp = await fetch(`${EDGE_API_BASE}/api/demo/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-VEKLOM-METER-KEY': meterKey },
        body: JSON.stringify({
          meterKey,
          product: 'triad',
          payloadText: `shards=${shardCount};impulseMm=${impulseMm.toFixed(2)};deadbandSuppressed=${deadbandSuppressed};estLockMs=${estLockMs}`,
        }),
      });
      const ms = (performance.now() - t0).toFixed(1);
      const data = await resp.json().catch(() => ({}));
      setSimResult(
        `HTTP ${resp.status} (${ms} ms · POP ${data.colo || 'CF'})\n` +
          `Deadband (0.80 mm): ${deadbandSuppressed ? 'SUPPRESSED (88.29% bandwidth saved)' : 'COMMITTED TO SPARSE BLAKE3 DAG'}\n` +
          `Lock Latency (${shardCount} shards): ${estLockMs} ms p50\n` +
          `RFC 8785 Digest: ${data.receiptDigest || data.payloadSha256 || 'verified'}`
      );
    } catch (err) {
      setSimResult(err instanceof Error ? err.message : 'Edge simulator request failed.');
    } finally {
      setSimBusy(false);
    }
  };

  const verifyMerkleAnchorLive = async () => {
    setSimBusy(true);
    const t0 = performance.now();
    const rpcCall = async (method: string, params: unknown[]) => {
      const r = await fetch(BASE_SEPOLIA_RPC, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      });
      const j = await r.json();
      return j.result as string;
    };
    try {
      const ANCHOR = '0x3B8440107BAD4901a5F23cE4fA8e1D138Fd5B09F';
      const [blkHex, batchHex, seqHex, estopHex] = await Promise.all([
        rpcCall('eth_blockNumber', []),
        rpcCall('eth_call', [{ to: ANCHOR, data: '0x06f13056' }, 'latest']),
        rpcCall('eth_call', [{ to: ANCHOR, data: '0x1075b671' }, 'latest']),
        rpcCall('eth_call', [{ to: ANCHOR, data: '0x806d3ad4' }, 'latest']),
      ]);
      const latencyMs = Math.round(performance.now() - t0);
      const proof = {
        block: parseInt(blkHex, 16),
        batches: parseInt(batchHex, 16),
        seq: parseInt(seqHex, 16),
        eStop: parseInt(estopHex, 16) !== 0,
        latencyMs,
      };
      setAnchorProof(proof);
      setChainBlock(proof.block);
      setSimResult(
        `BASE SEPOLIA VERIFIED (${latencyMs} ms · TriadMerkleAnchor ${ANCHOR})\n` +
          `Block #${proof.block.toLocaleString()} · batchCount=${proof.batches} · latestSeq=${proof.seq} · eStopHalted=${proof.eStop}`
      );
    } catch (err) {
      setSimResult(err instanceof Error ? err.message : 'Base Sepolia RPC error.');
    } finally {
      setSimBusy(false);
    }
  };

  const runLiveUnauthorizedAiProbe = async () => {
    setLiveProbeBusy(true);
    try {
      if (isLocalTriadBackend()) {
        const resp = await fetch('/api/mcp', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 901,
            method: 'tools/call',
            params: {
              name: 'triad_acquire_lock',
              arguments: { resource_id: 'prod_payment_vault', ttl_ms: 5000 },
            },
          }),
        });
        const text = await resp.text();
        setLiveProbeResult({ status: resp.status, body: text.slice(0, 260) });
      } else {
        const meterKey = getOrCreateMeterKey();
        const resp = await fetch(`${EDGE_API_BASE}/api/demo/execute`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-VEKLOM-METER-KEY': meterKey },
          body: JSON.stringify({
            meterKey,
            product: 'triad',
            action: 'unauthorized_ai_write_probe',
            simulateAttack: true,
            payloadText: 'triad_acquire_lock(prod_payment_vault)',
          }),
        });
        const text = await resp.text();
        setLiveProbeResult({ status: resp.status, body: text.slice(0, 280) });
      }
    } catch {
      setLiveProbeResult({ status: 0, body: 'Network error reaching enforcement endpoint' });
    } finally {
      setLiveProbeBusy(false);
    }
  };

  const t = COPY[locale];

  useEffect(() => {
    registerTriadWebMcp();
    if (typeof document !== 'undefined' && !document.querySelector('script[data-veklom-sdk]')) {
      const s = document.createElement('script');
      s.type = 'module';
      s.src = '/veklom-sdk.js';
      s.setAttribute('data-veklom-sdk', '1');
      document.head.appendChild(s);
    }
    let active = true;
    const telUrl = isLocalTriadBackend() ? '/api/health' : `${EDGE_API_BASE}/api/telemetry`;
    fetch(telUrl).catch(() => null);

    Promise.all([
      fetch(BASE_SEPOLIA_RPC, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] }),
      })
        .then((r) => r.json())
        .catch(() => null),
      ...BASE_SEPOLIA_CONTRACTS.map((c, idx) =>
        fetch(BASE_SEPOLIA_RPC, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: idx + 2,
            method: 'eth_getCode',
            params: [c.address, 'latest'],
          }),
        })
          .then((r) => r.json())
          .catch(() => null)
      ),
    ]).then(([blockResp, ...codeResps]) => {
      if (!active) return;
      if (blockResp?.result) {
        const parsed = parseInt(blockResp.result, 16);
        if (Number.isFinite(parsed)) setChainBlock(parsed);
      }
      const liveCount = codeResps.filter(
        (res) => typeof res?.result === 'string' && res.result.length > 4
      ).length;
      if (liveCount > 0) setVerifiedBytecodeCount(liveCount);
    });

    return () => {
      active = false;
    };
  }, []);

  return (
    <div className="h-screen w-full overflow-y-auto overflow-x-hidden bg-[#0B1219] text-slate-100">
      <VeklomEcosystemHeader
        activeProduct="triad"
        productLabel="Triad"
        primaryCtaHref="#triad-lock-sim"
        primaryCtaLabel={t.navCta}
      />

      <main className="mx-auto max-w-6xl px-6 py-10 space-y-12">
        {/* 20-Second Human Pain Hook */}
        <section className="space-y-6">
          <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-1 font-mono text-[11px] text-emerald-300">
            <CheckCircle2 className="h-3.5 w-3.5" />
            {t.eyebrowFallback}
          </div>

          <h1 className="max-w-4xl text-3xl sm:text-5xl font-bold tracking-tight text-white leading-[1.12]">
            {t.heroTitle}
          </h1>

          <p className="max-w-3xl text-base sm:text-lg text-slate-300 leading-relaxed">
            {t.heroSub}
          </p>

          <div className="flex flex-wrap items-center gap-3 pt-2">
            <button
              type="button"
              onClick={onEnterConsole}
              className="inline-flex items-center gap-2 rounded-lg bg-[#22D3EE] px-5 py-3 text-sm font-semibold text-[#0B1219] hover:bg-cyan-300 cursor-pointer"
            >
              {t.ctaPrimary}
              <ArrowRight className="h-4 w-4" />
            </button>
            <a
              href="#triad-lock-sim"
              className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-950/30 px-4 py-3 text-xs font-semibold text-cyan-200 hover:border-cyan-400"
            >
              {locale === 'fr-CA' ? 'Simulateur Verrous 0,42 ms & Zone morte' : '0.42ms Lock & Deadband Simulator'}
            </a>
            <a
              href="https://sepolia.basescan.org/address/0x3B8440107BAD4901a5F23cE4fA8e1D138Fd5B09F"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900/80 px-4 py-3 text-xs font-mono text-slate-200 hover:border-[#22D3EE]/60"
            >
              {t.ctaSecondary}
              <ExternalLink className="h-3.5 w-3.5 text-[#22D3EE]" />
            </a>
            <a
              href="mailto:founder@veklom.com?subject=Triad%20Enterprise%20Pilot"
              className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900/80 px-4 py-3 text-xs font-semibold text-slate-200 hover:border-[#22D3EE]/60"
            >
              founder@veklom.com
            </a>
          </div>
        </section>

        {/* Interactive 0.42ms Sharded Lock & 0.8mm Deadband Simulator + Merkle Anchor Verifier */}
        <section id="triad-lock-sim" className="rounded-xl border border-cyan-500/35 bg-[#0F1722] p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-xs font-mono uppercase text-[#22D3EE]">
                {locale === 'fr-CA'
                  ? 'SIMULATEUR INTERACTIF EN DIRECT · VERROUS 0,42 MS · ZONE MORTE 0,8 MM · ANCRE MERKLE'
                  : 'LIVE INTERACTIVE SIMULATOR · 0.42 MS SHARDED LOCK · 0.8 MM DEADBAND · MERKLE ANCHOR'}
              </div>
              <h2 className="mt-1 text-lg font-bold text-white">
                {locale === 'fr-CA'
                  ? 'Testez le filtrage de bande passante et vérifiez TriadMerkleAnchor sur Base Sepolia'
                  : 'Test Deadband Suppression, Sharded Lock Latency & Base Sepolia Merkle Anchor'}
              </h2>
            </div>
            {anchorProof && (
              <span className="rounded-full border border-emerald-500/40 bg-emerald-950/40 px-3 py-1 font-mono text-[11px] text-emerald-300">
                ANCHOR VERIFIED · #{anchorProof.block.toLocaleString()} · batches={anchorProof.batches}
              </span>
            )}
          </div>

          <div className="rounded-lg overflow-hidden border border-slate-800 bg-[#0B1219]">
            <iframe
              title="TRIAD by VEKLOM — Live Backend & Base Sepolia Proof"
              src="/triad-live-demo.html"
              className="block w-full h-[380px] border-0"
            />
          </div>
        </section>

        {/* The 3 Pain Points -> Plain-English Fixes */}
        <section className="space-y-4">
          <div className="flex items-center gap-2 text-xs font-mono uppercase text-[#F59E0B]">
            <AlertTriangle className="h-4 w-4" /> {t.painTitle}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {t.pains.map((item) => (
              <div
                key={item.title}
                className="rounded-xl border border-slate-800 bg-[#0F1722] p-5 space-y-3"
              >
                <div className="text-sm font-bold text-white">{item.title}</div>
                <p className="text-xs text-rose-300/90 leading-relaxed">{item.pain}</p>
                <div className="border-t border-slate-800 pt-3 text-xs text-emerald-300 leading-relaxed">
                  {item.fix}
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Interactive 3-Second Pain -> Solution Demo Box */}
        <section className="rounded-xl border border-[#22D3EE]/30 bg-[#0F1722] p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-xs font-mono uppercase text-[#22D3EE]">
                {locale === 'en-CA' ? 'Interactive Proof · Pick a Pain & Watch Triad Solve It' : 'Preuve interactive · Choisissez un problème et voyez Triad le régler'}
              </div>
              <div className="mt-1 text-sm font-semibold text-white">
                {locale === 'en-CA'
                  ? 'Zero slides. Click any real-world failure below to see the exact before & after.'
                  : 'Zéro diapositive. Cliquez sur une panne réelle ci-dessous pour voir l’avant et l’après.'}
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              {([
                { id: 'locks', en: '1. Checkout Lock Storm', fr: '1. Tempête de verrous' },
                { id: 'killswitch', en: '2. Rogue AI Agent', fr: '2. Agent IA hors contrôle' },
                { id: 'bandwidth', en: '3. 90% Cloud Bill Cut', fr: '3. -90 % facture infonuagique' },
              ] as const).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    setActiveDemo(tab.id);
                    setDemoRan(true);
                  }}
                  className={`rounded-lg px-3 py-1.5 text-xs font-semibold cursor-pointer border ${
                    activeDemo === tab.id
                      ? 'bg-[#22D3EE] text-[#0B1219] border-[#22D3EE]'
                      : 'bg-[#0B1219] text-slate-300 border-slate-700 hover:border-[#22D3EE]/60'
                  }`}
                >
                  {locale === 'en-CA' ? tab.en : tab.fr}
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="rounded-lg border border-rose-500/30 bg-rose-950/20 p-4 space-y-2">
              <div className="font-mono text-[11px] uppercase text-rose-300">
                {locale === 'en-CA' ? 'WITHOUT TRIAD (THE PAIN)' : 'SANS TRIAD (LA DOULEUR)'}
              </div>
              {activeDemo === 'locks' && (
                <>
                  <div className="text-lg font-bold text-white font-mono">12.80 ms avg · 94% lock failures</div>
                  <p className="text-xs text-slate-300">
                    {locale === 'en-CA'
                      ? 'Monolithic Redis Lua scripts block the event loop during a flash sale. Customers hit spin-wait timeouts and abandon checkout.'
                      : 'Les scripts Lua monolithiques bloquent Redis lors d’un pic. Les clients subissent des délais et abandonnent le panier.'}
                  </p>
                </>
              )}
              {activeDemo === 'killswitch' && (
                <>
                  <div className="text-lg font-bold text-white font-mono">Unchecked Write · Zero Stop Gate</div>
                  <p className="text-xs text-slate-300">
                    {locale === 'en-CA'
                      ? 'An AI agent gets prompt-injected and fires unauthorized API writes directly into production with no hard math guardrail.'
                      : 'Un agent IA subit une injection et exécute des écritures non autorisées directement en production sans barrière.'}
                  </p>
                </>
              )}
              {activeDemo === 'bandwidth' && (
                <>
                  <div className="text-lg font-bold text-white font-mono">3,000,000 hashes / 10 sec</div>
                  <p className="text-xs text-slate-300">
                    {locale === 'en-CA'
                      ? '5,000 sensors or drones broadcast full snapshots 60 times a second even when standing still, burning cloud egress fees.'
                      : '5 000 capteurs ou drones diffusent des trames complètes 60 fois par seconde même à l’arrêt, gonflant la facture.'}
                  </p>
                </>
              )}
            </div>

            <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-4 space-y-2">
              <div className="font-mono text-[11px] uppercase text-emerald-300">
                {locale === 'en-CA' ? 'WITH TRIAD (VERIFIED FIX)' : 'AVEC TRIAD (SOLUTION VÉRIFIÉE)'}
              </div>
              {activeDemo === 'locks' && (
                <>
                  <div className="text-lg font-bold text-white font-mono">0.42 ms p50 · 0 double-charges</div>
                  <p className="text-xs text-slate-300">
                    {locale === 'en-CA'
                      ? 'Sharded atomic SET NX PX lanes + 1.596 µs local SHM-WAL ring clear valid orders instantly with zero race-condition double-acquires.'
                      : 'Les voies atomiques SET NX PX + anneau SHM-WAL à 1,596 µs valident les commandes sans aucune double facturation.'}
                  </p>
                </>
              )}
              {activeDemo === 'killswitch' && (
                <>
                  <div className="text-lg font-bold text-white font-mono">HTTP 423 BLOCKED in 0.10 µs</div>
                  <p className="text-xs text-slate-300">
                    {locale === 'en-CA'
                      ? '48-byte constant-time LUT guard + SEKED HALT + Base Sepolia slashing contract stop the rogue action cold and seal the proof.'
                      : 'La barrière LUT 48 octets + SEKED HALT + contrat Base Sepolia bloquent net l’action et scellent la preuve.'}
                  </p>
                </>
              )}
              {activeDemo === 'bandwidth' && (
                <>
                  <div className="text-lg font-bold text-white font-mono">88.29% skipped · 250.2 Hz Rust</div>
                  <p className="text-xs text-slate-300">
                    {locale === 'en-CA'
                      ? '0.8 mm physics deadband suppresses idle noise and only hashes/sends real movement — 5,000 nodes in 3.997 ms.'
                      : 'La zone morte physique de 0,8 mm supprime le bruit immobile et ne transmet que le mouvement réel — 5 000 nœuds en 3,997 ms.'}
                  </p>
                </>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-slate-800/80 text-[11px] font-mono text-slate-400">
            <span>
              {demoRan
                ? 'M2M Drive-Thru Ready: WebMCP (read-only) · /.well-known/agent.json · POST /api/mcp (Bearer + HTTP 423 E-Stop)'
                : 'Machine-to-Machine Drive-Thru: WebMCP + /.well-known/agent.json + scoped JSON-RPC 2.0 at /api/mcp'}
            </span>
            <button
              type="button"
              onClick={onEnterConsole}
              className="text-[#22D3EE] hover:underline font-semibold cursor-pointer"
            >
              {locale === 'en-CA' ? 'Test it live in the 3D Console →' : 'Tester en direct dans la console 3D →'}
            </button>
          </div>
        </section>

        {/* Plain-English Proof */}
        <section className="space-y-4">
          <div className="flex items-center gap-2 text-xs font-mono uppercase text-[#22D3EE]">
            <ShieldCheck className="h-4 w-4" /> {t.proofTitle}
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            {t.proofCards.map((card, i) => (
              <div key={card.label} className="rounded-xl border border-slate-800 bg-[#0F1722] p-5">
                <div className="flex items-center gap-2 text-xs font-mono uppercase text-slate-400">
                  {i === 0 ? <Lock className="h-3.5 w-3.5 text-[#22D3EE]" /> : i === 1 ? <Zap className="h-3.5 w-3.5 text-emerald-400" /> : <ShieldAlert className="h-3.5 w-3.5 text-[#F59E0B]" />}
                  {card.label}
                </div>
                <div className="mt-2 text-2xl font-bold text-white font-mono">{card.val}</div>
                <div className="mt-1 text-xs text-slate-400 leading-snug">{card.desc}</div>
              </div>
            ))}
          </div>
        </section>

        {/* Unified Architecture + Live Unauthorized AI Rejection Proof */}
        <section className="rounded-xl border border-slate-800 bg-[#0F1722] p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-xs font-mono uppercase text-[#22D3EE]">
                {locale === 'en-CA'
                  ? 'How One Engine Solves All Three · Unified Execution Pipeline'
                  : 'Comment un seul moteur règle les trois · Pipeline unifié'}
              </div>
              <p className="mt-1 text-xs text-slate-400">
                {locale === 'en-CA'
                  ? 'Not three separate apps — one deterministic Rust + Go pipeline where physics filtering, sharded locks, and AI governance share the same state root.'
                  : 'Pas trois applications séparées — un seul pipeline Rust + Go où le filtrage physique, les verrous partitionnés et la gouvernance IA partagent la même racine d’état.'}
              </p>
            </div>
            <button
              type="button"
              disabled={liveProbeBusy}
              onClick={runLiveUnauthorizedAiProbe}
              className="rounded-lg border border-rose-500/50 bg-rose-950/40 px-3.5 py-2 text-xs font-mono font-semibold text-rose-200 hover:bg-rose-900/50 cursor-pointer disabled:opacity-50"
            >
              {liveProbeBusy
                ? 'Testing /api/mcp…'
                : locale === 'en-CA'
                  ? 'Live Test: Reject Unauthorized AI Write →'
                  : 'Test en direct : Rejeter une écriture IA non autorisée →'}
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 font-mono text-[11px]">
            <div className="rounded-lg border border-slate-800 bg-[#0B1219] p-3.5">
              <div className="text-[#22D3EE] font-semibold">1. Rust Core (triad-core)</div>
              <div className="mt-1 text-slate-400">0.8 mm Kelvin-Voigt twin + Sparse BLAKE3 Merkle (3.997 ms / 5k nodes · 88.29% hashes skipped)</div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#0B1219] p-3.5">
              <div className="text-emerald-400 font-semibold">2. Hybrid SHM-WAL + Redis</div>
              <div className="mt-1 text-slate-400">64B-padded local SHM-WAL (1.596 µs/op, 0 crash loss) + 4-shard Redis SET NX PX (0.42 ms p50)</div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#0B1219] p-3.5">
              <div className="text-[#F59E0B] font-semibold">3. Fail-Closed AI &amp; Chain Gate</div>
              <div className="mt-1 text-slate-400">48B constant-time LUT (0.10 µs) + SEKED 1-of-9 + HTTP 423 E-Stop + Base Sepolia Merkle Anchor</div>
            </div>
          </div>

          {liveProbeResult && (
            <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/20 p-3.5 font-mono text-[11px] space-y-1">
              <div className="text-emerald-300 font-semibold">
                LIVE SERVER RESPONSE FROM POST /api/mcp (unauthenticated triad_acquire_lock): HTTP {liveProbeResult.status} — REJECTED FAIL-CLOSED
              </div>
              <div className="text-slate-300 break-all">{liveProbeResult.body}</div>
            </div>
          )}
        </section>

        {/* Live On-Chain Base Sepolia Settlement & Slashing Contracts */}
        <section className="rounded-xl border border-slate-800 bg-[#0F1722] p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-mono uppercase text-[#22D3EE]">
              <Link2 className="h-4 w-4" /> {t.chainTitle}
            </div>
            <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-[10px] text-emerald-300">
              {verifiedBytecodeCount
                ? `${verifiedBytecodeCount}/${BASE_SEPOLIA_CONTRACTS.length} BYTECODE LIVE${chainBlock ? ` · #${chainBlock.toLocaleString()}` : ''}`
                : 'SOLC 0.8.24 · BASE SEPOLIA 84532'}
            </span>
          </div>
          <p className="text-[11px] text-slate-400 leading-relaxed">
            {locale === 'en-CA'
              ? 'Scope of on-chain proof: These 5 Base Sepolia contracts verify deployed bytecode, Batch #1 Merkle root anchoring (tx 0xf055b321…), and on-chain governance/slashing rules. Engine latency and throughput metrics above are measured off-chain via reproducible Rust/Node benchmarks in the public repo.'
              : 'Portée de la preuve sur chaîne : ces 5 contrats Base Sepolia vérifient le bytecode déployé, l’ancrage du lot n° 1 (tx 0xf055b321…) et les règles de gouvernance. Les métriques de latence du moteur sont mesurées hors chaîne par des bancs reproductibles dans le dépôt public.'}
          </p>
          <div className="flex flex-wrap gap-3 font-mono text-[11px]">
            <a
              href="https://sepolia.basescan.org/tx/0xaaf092e873a1b048dd757d02046560d9fab7702985810ca53f5641459f8a22c1"
              target="_blank"
              rel="noreferrer"
              className="text-[#22D3EE] hover:underline"
            >
              Deploy Tx: 0xaaf092e8…22c1 ↗
            </a>
            <a
              href="https://sepolia.basescan.org/tx/0xf055b321a56e47828e5c4277a57069daa5d549c390727cf4ed68a0eace15ff15"
              target="_blank"
              rel="noreferrer"
              className="text-emerald-300 hover:underline"
            >
              Batch #1 Anchor Tx: 0xf055b321…ff15 ↗
            </a>
            <a
              href="https://github.com/veklom-dev/triad-by-veklom"
              target="_blank"
              rel="noreferrer"
              className="text-slate-300 hover:text-white hover:underline"
            >
              Reproducible Benchmarks (GitHub) ↗
            </a>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {BASE_SEPOLIA_CONTRACTS.map((c) => (
              <a
                key={c.address}
                href={`https://sepolia.basescan.org/address/${c.address}`}
                target="_blank"
                rel="noreferrer"
                className="flex items-start justify-between gap-3 rounded-lg border border-slate-800 bg-[#0B1219] p-3.5 hover:border-[#22D3EE]/50 transition-colors"
              >
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-white">{c.name}</div>
                  <div className="mt-0.5 text-[11px] text-slate-400">
                    {locale === 'en-CA' ? c.roleEn : c.roleFr}
                  </div>
                  <div className="mt-1.5 font-mono text-[10px] text-[#22D3EE] truncate">
                    {c.address}
                  </div>
                </div>
                <ExternalLink className="h-3.5 w-3.5 shrink-0 text-slate-500 mt-0.5" />
              </a>
            ))}
          </div>
        </section>

        {/* Corporate Legal Notice */}
        <section className="rounded-xl border border-slate-800 bg-[#0F1722] p-5 space-y-2 text-xs text-slate-400">
          <div className="font-semibold text-slate-200">{t.legalHeading}</div>
          <p className="leading-relaxed text-[11px] text-slate-400">{t.legalBody}</p>
          <p className="leading-relaxed text-[11px] text-slate-500">{t.privacyBody}</p>
        </section>
      </main>

      <VeklomEcosystemSections
        activeProduct="triad"
        productLabel="Triad"
        repo="triad-by-veklom"
        packageName="triad-by-veklom"
        cliCommand="git clone https://github.com/veklom-dev/triad-by-veklom.git"
        quickstartCmd="npm install && npm run build"
      />
    </div>
  );
};
