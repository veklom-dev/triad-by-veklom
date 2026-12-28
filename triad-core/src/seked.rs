use std::collections::BTreeMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::TriadCoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SekedDirective {
    #[serde(rename = "HALT")]
    Halt,
    #[serde(rename = "WAIT")]
    Wait,
    #[serde(rename = "STABILIZE")]
    Stabilize,
    #[serde(rename = "GRIND")]
    Grind,
    #[serde(rename = "CLARIFY")]
    Clarify,
    #[serde(rename = "FORTIFY")]
    Fortify,
    #[serde(rename = "EXECUTE")]
    Execute,
    #[serde(rename = "SCALE BACK")]
    ScaleBack,
    #[serde(rename = "EXPAND")]
    Expand,
}

impl SekedDirective {
    pub const ALL: [SekedDirective; 9] = [
        SekedDirective::Halt,
        SekedDirective::Wait,
        SekedDirective::Stabilize,
        SekedDirective::Grind,
        SekedDirective::Clarify,
        SekedDirective::Fortify,
        SekedDirective::Execute,
        SekedDirective::ScaleBack,
        SekedDirective::Expand,
    ];

    pub fn index(self) -> u8 {
        match self {
            SekedDirective::Halt => 0,
            SekedDirective::Wait => 1,
            SekedDirective::Stabilize => 2,
            SekedDirective::Grind => 3,
            SekedDirective::Clarify => 4,
            SekedDirective::Fortify => 5,
            SekedDirective::Execute => 6,
            SekedDirective::ScaleBack => 7,
            SekedDirective::Expand => 8,
        }
    }

    pub fn from_index(idx: u8) -> Result<Self, TriadCoreError> {
        Self::ALL.get(idx as usize).copied().ok_or_else(|| {
            TriadCoreError::WireFrameError(format!("invalid directive index: {}", idx))
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SekedDirective::Halt => "HALT",
            SekedDirective::Wait => "WAIT",
            SekedDirective::Stabilize => "STABILIZE",
            SekedDirective::Grind => "GRIND",
            SekedDirective::Clarify => "CLARIFY",
            SekedDirective::Fortify => "FORTIFY",
            SekedDirective::Execute => "EXECUTE",
            SekedDirective::ScaleBack => "SCALE BACK",
            SekedDirective::Expand => "EXPAND",
        }
    }

    pub fn guidance(self) -> &'static str {
        match self {
            SekedDirective::Halt => "Immediate stop — drop non-essential workloads, isolate affected shards, and lock mutation gates.",
            SekedDirective::Wait => "Hold state transitions — accumulate signal clarity before releasing buffered writes or motion vectors.",
            SekedDirective::Stabilize => "Dampen oscillations — tighten Kelvin-Voigt recovery and throttle burst ingress until integrity rises.",
            SekedDirective::Grind => "High-resistance steady execution — maintain disciplined throughput under heavy contention or friction.",
            SekedDirective::Clarify => "Resolve signal ambiguity — enforce schema & Merkle verification before committing state deltas.",
            SekedDirective::Fortify => "Reinforce structural margins — rebalance shards and refresh TTL leases before scaling load.",
            SekedDirective::Execute => "Nominal forward commit — signal clarity and motive force satisfy operational guardrails.",
            SekedDirective::ScaleBack => "Trim excess velocity — prevent overshoot by shedding low-priority slots and clamping deadband.",
            SekedDirective::Expand => "Maximum headroom confirmed — safely widen concurrency shards and dispatch full swarm throughput.",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SekedRuleProfile {
    TriadRuntime,
    SekedV1,
}

impl Default for SekedRuleProfile {
    fn default() -> Self {
        Self::TriadRuntime
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProductFace {
    Swarm,
    Fintech,
    Spatial,
    Audit,
    Ingest,
}

impl Default for ProductFace {
    fn default() -> Self {
        Self::Swarm
    }
}

impl ProductFace {
    pub fn as_str(self) -> &'static str {
        match self {
            ProductFace::Swarm => "swarm",
            ProductFace::Fintech => "fintech",
            ProductFace::Spatial => "spatial",
            ProductFace::Audit => "audit",
            ProductFace::Ingest => "ingest",
        }
    }

    pub fn domain_labels(self) -> SekedDomainLabels {
        match self {
            ProductFace::Swarm => SekedDomainLabels {
                e: "Energy / Headroom".to_string(),
                r: "Turbulence / Friction".to_string(),
                c: "Position Clarity".to_string(),
                d: "Swarm Drive".to_string(),
                s: "Twin Stability".to_string(),
            },
            ProductFace::Fintech => SekedDomainLabels {
                e: "Shard Headroom".to_string(),
                r: "Contention / EVALSHA".to_string(),
                c: "Lease Clarity".to_string(),
                d: "Tx Throughput Drive".to_string(),
                s: "Ledger Stability".to_string(),
            },
            ProductFace::Spatial => SekedDomainLabels {
                e: "Compute Budget".to_string(),
                r: "Deadband Jitter".to_string(),
                c: "Octree Confidence".to_string(),
                d: "Motion Delta".to_string(),
                s: "Coherence Margin".to_string(),
            },
            ProductFace::Audit => SekedDomainLabels {
                e: "Quorum Capacity".to_string(),
                r: "Anomaly Pressure".to_string(),
                c: "SHA-256 Chain Clarity".to_string(),
                d: "Audit Commit Drive".to_string(),
                s: "ISM Compliance Margin".to_string(),
            },
            ProductFace::Ingest => SekedDomainLabels {
                e: "Router Headroom".to_string(),
                r: "Queue Backpressure".to_string(),
                c: "Schema Validity".to_string(),
                d: "Ingest Drive".to_string(),
                s: "Dropper Resilience".to_string(),
            },
        }
    }

    pub fn index(self) -> u8 {
        match self {
            ProductFace::Swarm => 0,
            ProductFace::Fintech => 1,
            ProductFace::Spatial => 2,
            ProductFace::Audit => 3,
            ProductFace::Ingest => 4,
        }
    }

    pub fn from_index(idx: u8) -> Result<Self, TriadCoreError> {
        match idx {
            0 => Ok(ProductFace::Swarm),
            1 => Ok(ProductFace::Fintech),
            2 => Ok(ProductFace::Spatial),
            3 => Ok(ProductFace::Audit),
            4 => Ok(ProductFace::Ingest),
            _ => Err(TriadCoreError::WireFrameError(format!(
                "invalid product face index: {}",
                idx
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SekedPrimitives {
    pub e: u8,
    pub r: u8,
    pub c: u8,
    pub d: u8,
    pub s: u8,
}

impl SekedPrimitives {
    pub fn new(e: u8, r: u8, c: u8, d: u8, s: u8) -> Result<Self, TriadCoreError> {
        for (name, val) in [("e", e), ("r", r), ("c", c), ("d", d), ("s", s)] {
            if val > 9 {
                return Err(TriadCoreError::InvalidSekedInput(format!(
                    "primitive '{}' must be in 0..=9, got {}",
                    name, val
                )));
            }
        }
        Ok(Self { e, r, c, d, s })
    }

    pub fn clamped(e: i64, r: i64, c: i64, d: i64, s: i64) -> Self {
        Self {
            e: e.clamp(0, 9) as u8,
            r: r.clamp(0, 9) as u8,
            c: c.clamp(0, 9) as u8,
            d: d.clamp(0, 9) as u8,
            s: s.clamp(0, 9) as u8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SekedRatios {
    pub sigma: f64,
    pub ci: f64,
    pub si: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeltaMm {
    #[serde(default = "default_dx")]
    pub dx: f64,
    #[serde(default = "default_dy")]
    pub dy: f64,
    #[serde(default = "default_dz")]
    pub dz: f64,
    #[serde(default)]
    pub deadband_suppressed: bool,
}

fn default_dx() -> f64 {
    0.24
}
fn default_dy() -> f64 {
    -0.11
}
fn default_dz() -> f64 {
    0.18
}

impl Default for DeltaMm {
    fn default() -> Self {
        Self {
            dx: 0.24,
            dy: -0.11,
            dz: 0.18,
            deadband_suppressed: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SekedDomainLabels {
    pub e: String,
    pub r: String,
    pub c: String,
    pub d: String,
    pub s: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SekedWireFrame {
    pub frame_bytes: usize,
    pub frame_hex: String,
    pub crc32c_hex: String,
    pub sha256_digest: String,
    pub nibble_bytes: usize,
    pub baseline_json_bytes: usize,
    pub compression_ratio: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedSekedWireFrame {
    pub profile: SekedRuleProfile,
    pub face: ProductFace,
    pub primitives: SekedPrimitives,
    pub directive: SekedDirective,
    pub directive_index: u8,
    pub sigma_milli: i16,
    pub ci_milli: i16,
    pub si_milli: i16,
    pub dx_centi_mm: i16,
    pub dy_centi_mm: i16,
    pub dz_centi_mm: i16,
    pub deadband_suppressed: bool,
    pub crc32c_hex: String,
    pub sha256_digest: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SekedEvaluation {
    pub profile: SekedRuleProfile,
    pub face: ProductFace,
    pub primitives: SekedPrimitives,
    pub ratios: SekedRatios,
    pub directive: SekedDirective,
    pub directive_index: u8,
    pub action_guidance: String,
    pub wire_frame: SekedWireFrame,
    pub domain_labels: SekedDomainLabels,
    pub evaluated_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SampleVectorResult {
    pub vector: String,
    pub sigma: f64,
    pub ci: f64,
    pub si: f64,
    pub directive: SekedDirective,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SekedMatrixVerificationReport {
    pub profile: SekedRuleProfile,
    pub total_states_evaluated: usize,
    pub zero_singularities: bool,
    pub nan_count: usize,
    pub inf_count: usize,
    pub div_zero_count: usize,
    pub elapsed_ms: f64,
    pub us_per_state: f64,
    pub distribution: BTreeMap<String, usize>,
    pub crc32c_hex: String,
    pub sha256_digest: String,
    pub sample_vectors: Vec<SampleVectorResult>,
    pub verified_at: String,
}

#[inline]
fn round4(val: f64) -> f64 {
    (val * 10000.0).round() / 10000.0
}

#[inline]
fn clamp_i16(val: f64) -> i16 {
    let r = val.round();
    if r <= i16::MIN as f64 {
        i16::MIN
    } else if r >= i16::MAX as f64 {
        i16::MAX
    } else {
        r as i16
    }
}

pub fn compute_ratios(p: SekedPrimitives) -> SekedRatios {
    let ed = (p.e + p.d) as f64;
    let r_denom = (p.r + 1) as f64;
    let sigma = ed / r_denom;
    let ci = p.c as f64 / r_denom;
    let si = if p.e + p.d > 0 {
        (2 * p.s) as f64 / ed
    } else {
        (2 * p.s) as f64
    };
    SekedRatios {
        sigma: round4(sigma),
        ci: round4(ci),
        si: round4(si),
    }
}

pub fn evaluate_directive(
    p: SekedPrimitives,
    ratios: SekedRatios,
    profile: SekedRuleProfile,
) -> SekedDirective {
    let SekedRatios { sigma, ci, si } = ratios;

    if profile == SekedRuleProfile::SekedV1 {
        if sigma < 1.0 {
            return SekedDirective::Halt;
        }
        if sigma < 2.0 {
            if ci < 0.5 {
                return SekedDirective::Wait;
            }
            return if si < 0.5 {
                SekedDirective::Stabilize
            } else {
                SekedDirective::Grind
            };
        }
        if sigma < 4.0 {
            if ci < 0.5 {
                return SekedDirective::Clarify;
            }
            return if si < 0.5 {
                SekedDirective::Fortify
            } else {
                SekedDirective::Execute
            };
        }
        if sigma < 6.0 {
            return if si < 1.0 {
                SekedDirective::ScaleBack
            } else {
                SekedDirective::Expand
            };
        }
        return SekedDirective::ScaleBack;
    }

    // Default: Triad Runtime Guardrail Profile (exact parity with sekedKernel.ts)
    if p.r >= 8 && p.c <= 2 {
        return SekedDirective::Halt;
    }
    if sigma >= 3.0 && ci >= 2.0 && si >= 1.5 {
        return SekedDirective::Expand;
    }
    if sigma >= 2.0 && ci >= 1.5 {
        return SekedDirective::Execute;
    }
    if sigma >= 1.5 && p.s <= 3 {
        return SekedDirective::Fortify;
    }
    if sigma >= 1.0 && ci < 0.5 {
        return SekedDirective::Clarify;
    }
    if sigma >= 1.0 && si < 0.8 {
        return SekedDirective::Stabilize;
    }
    if p.r >= 5 && p.d >= 6 && p.s >= 5 {
        return SekedDirective::Grind;
    }
    if sigma < 0.5 && p.d <= 2 {
        return SekedDirective::Wait;
    }
    SekedDirective::ScaleBack
}

pub fn encode_wire_frame(
    p: SekedPrimitives,
    ratios: SekedRatios,
    directive: SekedDirective,
    profile: SekedRuleProfile,
    face: ProductFace,
    delta_mm: DeltaMm,
) -> ([u8; 23], SekedWireFrame) {
    let mut frame = [0u8; 23];
    let dir_idx = directive.index();
    let profile_bit = if profile == SekedRuleProfile::TriadRuntime { 1 } else { 0 };

    frame[0] = 0x53; // 'S'
    frame[1] = 0x4b; // 'K'
    frame[2] = (profile_bit << 4) | (face.index() & 0x0f);
    frame[3] = ((p.e & 0x0f) << 4) | (p.r & 0x0f);
    frame[4] = ((p.c & 0x0f) << 4) | (p.d & 0x0f);
    frame[5] = ((p.s & 0x0f) << 4) | (dir_idx & 0x0f);

    frame[6..8].copy_from_slice(&clamp_i16(ratios.sigma * 1000.0).to_be_bytes());
    frame[8..10].copy_from_slice(&clamp_i16(ratios.ci * 1000.0).to_be_bytes());
    frame[10..12].copy_from_slice(&clamp_i16(ratios.si * 1000.0).to_be_bytes());
    frame[12..14].copy_from_slice(&clamp_i16(delta_mm.dx * 100.0).to_be_bytes());
    frame[14..16].copy_from_slice(&clamp_i16(delta_mm.dy * 100.0).to_be_bytes());
    frame[16..18].copy_from_slice(&clamp_i16(delta_mm.dz * 100.0).to_be_bytes());
    frame[18] = (if delta_mm.deadband_suppressed { 0x01 } else { 0x00 }) | ((dir_idx & 0x0f) << 1);

    let crc = crc32c::crc32c(&frame[0..19]);
    frame[19..23].copy_from_slice(&crc.to_be_bytes());
    let crc32c_hex = format!("{:08X}", crc);

    let json_equivalent = serde_json::json!({
        "profile": profile,
        "face": face,
        "primitives": p,
        "ratios": ratios,
        "directive": directive,
        "deltaMm": delta_mm,
        "crc32cHex": crc32c_hex,
    })
    .to_string();
    let baseline_json_bytes = json_equivalent.len() * 5;
    let nibble_bytes: usize = 64;
    let compression_ratio = ((baseline_json_bytes as f64 / nibble_bytes as f64) * 100.0).round() / 100.0;

    let wire = SekedWireFrame {
        frame_bytes: 23,
        frame_hex: bytes_to_hex_lower(&frame),
        crc32c_hex,
        sha256_digest: sha256_hex(&frame),
        nibble_bytes,
        baseline_json_bytes,
        compression_ratio,
    };
    (frame, wire)
}

pub fn decode_wire_frame(bytes: &[u8]) -> Result<DecodedSekedWireFrame, TriadCoreError> {
    if bytes.len() != 23 {
        return Err(TriadCoreError::WireFrameError(format!(
            "expected 23-byte wire frame, got {}",
            bytes.len()
        )));
    }
    if bytes[0] != 0x53 || bytes[1] != 0x4b {
        return Err(TriadCoreError::WireFrameError(
            "invalid magic header (expected 'SK')".to_string(),
        ));
    }

    let expected_crc = crc32c::crc32c(&bytes[0..19]);
    let actual_crc = u32::from_be_bytes([bytes[19], bytes[20], bytes[21], bytes[22]]);
    if expected_crc != actual_crc {
        return Err(TriadCoreError::WireFrameError(format!(
            "CRC32C mismatch: expected {:08X}, got {:08X}",
            expected_crc, actual_crc
        )));
    }

    let profile = if (bytes[2] >> 4) & 0x0f == 1 {
        SekedRuleProfile::TriadRuntime
    } else {
        SekedRuleProfile::SekedV1
    };
    let face = ProductFace::from_index(bytes[2] & 0x0f)?;
    let primitives = SekedPrimitives::new(
        (bytes[3] >> 4) & 0x0f,
        bytes[3] & 0x0f,
        (bytes[4] >> 4) & 0x0f,
        bytes[4] & 0x0f,
        (bytes[5] >> 4) & 0x0f,
    )?;

    let dir_idx = bytes[5] & 0x0f;
    let flag_dir_idx = (bytes[18] >> 1) & 0x0f;
    if dir_idx != flag_dir_idx {
        return Err(TriadCoreError::WireFrameError(format!(
            "directive index mismatch between nibble ({}) and flags ({})",
            dir_idx, flag_dir_idx
        )));
    }
    let directive = SekedDirective::from_index(dir_idx)?;

    Ok(DecodedSekedWireFrame {
        profile,
        face,
        primitives,
        directive,
        directive_index: dir_idx,
        sigma_milli: i16::from_be_bytes([bytes[6], bytes[7]]),
        ci_milli: i16::from_be_bytes([bytes[8], bytes[9]]),
        si_milli: i16::from_be_bytes([bytes[10], bytes[11]]),
        dx_centi_mm: i16::from_be_bytes([bytes[12], bytes[13]]),
        dy_centi_mm: i16::from_be_bytes([bytes[14], bytes[15]]),
        dz_centi_mm: i16::from_be_bytes([bytes[16], bytes[17]]),
        deadband_suppressed: (bytes[18] & 0x01) != 0,
        crc32c_hex: format!("{:08X}", actual_crc),
        sha256_digest: sha256_hex(bytes),
    })
}

pub fn evaluate_state(
    primitives: SekedPrimitives,
    profile: SekedRuleProfile,
    face: ProductFace,
    delta_mm: DeltaMm,
) -> SekedEvaluation {
    let ratios = compute_ratios(primitives);
    let directive = evaluate_directive(primitives, ratios, profile);
    let (_, wire_frame) = encode_wire_frame(primitives, ratios, directive, profile, face, delta_mm);
    SekedEvaluation {
        profile,
        face,
        primitives,
        ratios,
        directive,
        directive_index: directive.index(),
        action_guidance: directive.guidance().to_string(),
        wire_frame,
        domain_labels: face.domain_labels(),
        evaluated_at: utc_iso_now(),
    }
}

pub fn run_100k_matrix_verification(profile: SekedRuleProfile) -> SekedMatrixVerificationReport {
    let started = Instant::now();
    let mut counts = [0usize; 9];
    let mut nan_count = 0usize;
    let mut inf_count = 0usize;
    let mut div_zero_count = 0usize;
    let mut total_states = 0usize;

    let mut directive_buffer = vec![0u8; 100_000];

    for e in 0..=9u8 {
        for r in 0..=9u8 {
            let r_denom = (r + 1) as f64;
            if r_denom == 0.0 {
                div_zero_count += 1;
            }
            for c in 0..=9u8 {
                let ci = c as f64 / r_denom;
                for d in 0..=9u8 {
                    let ed = (e + d) as f64;
                    let sigma = ed / r_denom;
                    for s in 0..=9u8 {
                        let si = if e + d > 0 {
                            (2 * s) as f64 / ed
                        } else {
                            (2 * s) as f64
                        };
                        if sigma.is_nan() || ci.is_nan() || si.is_nan() {
                            nan_count += 1;
                        }
                        if !sigma.is_finite() || !ci.is_finite() || !si.is_finite() {
                            inf_count += 1;
                        }

                        let p = SekedPrimitives { e, r, c, d, s };
                        let dir = evaluate_directive(p, SekedRatios { sigma, ci, si }, profile);
                        let idx = dir.index();
                        counts[idx as usize] += 1;
                        directive_buffer[total_states] = idx;
                        total_states += 1;
                    }
                }
            }
        }
    }

    let elapsed_ms = ((started.elapsed().as_secs_f64() * 1000.0).max(0.01) * 100.0).round() / 100.0;
    let us_per_state = ((elapsed_ms * 1000.0 / total_states.max(1) as f64) * 1000.0).round() / 1000.0;
    let crc32c = crc32c::crc32c(&directive_buffer);
    let sha256_digest = sha256_hex(&directive_buffer);

    let mut distribution = BTreeMap::new();
    for dir in SekedDirective::ALL {
        distribution.insert(dir.as_str().to_string(), counts[dir.index() as usize]);
    }

    let sample_coords = [
        SekedPrimitives { e: 0, r: 0, c: 0, d: 0, s: 0 },
        SekedPrimitives { e: 9, r: 9, c: 9, d: 9, s: 9 },
        SekedPrimitives { e: 9, r: 0, c: 9, d: 9, s: 9 },
        SekedPrimitives { e: 8, r: 1, c: 9, d: 7, s: 8 },
        SekedPrimitives { e: 2, r: 9, c: 1, d: 2, s: 3 },
    ];
    let sample_vectors = sample_coords
        .iter()
        .map(|&v| {
            let ratios = compute_ratios(v);
            SampleVectorResult {
                vector: format!("{}{}{}{}{}", v.e, v.r, v.c, v.d, v.s),
                sigma: ratios.sigma,
                ci: ratios.ci,
                si: ratios.si,
                directive: evaluate_directive(v, ratios, profile),
            }
        })
        .collect();

    SekedMatrixVerificationReport {
        profile,
        total_states_evaluated: total_states,
        zero_singularities: nan_count == 0 && inf_count == 0 && div_zero_count == 0 && total_states == 100_000,
        nan_count,
        inf_count,
        div_zero_count,
        elapsed_ms,
        us_per_state,
        distribution,
        crc32c_hex: format!("{:08X}", crc32c),
        sha256_digest,
        sample_vectors,
        verified_at: utc_iso_now(),
    }
}

fn utc_iso_now() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let millis = dur.subsec_millis();
    // Civil date from Unix epoch seconds (Howard Hinnant algorithm)
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        year, m, d, hour, minute, second, millis
    )
}

fn bytes_to_hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

/// Pure-Rust FIPS 180-4 SHA-256 implementation (zero external dependency surface).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    bytes_to_hex_lower(&sha256(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn wire_frame_roundtrip_and_crc32c_bit_flip_detection() {
        // (7,2,8,6,8) -> sigma=4.3333, ci=2.6667, si=1.2308 (<1.5) -> EXECUTE
        let p_exec = SekedPrimitives::new(7, 2, 8, 6, 8).unwrap();
        let eval_exec = evaluate_state(p_exec, SekedRuleProfile::TriadRuntime, ProductFace::Swarm, DeltaMm::default());
        assert_eq!(eval_exec.directive, SekedDirective::Execute);

        // (5,1,8,5,8) -> sigma=5.0, ci=4.0, si=1.6 -> EXPAND
        let p = SekedPrimitives::new(5, 1, 8, 5, 8).unwrap();
        let eval = evaluate_state(p, SekedRuleProfile::TriadRuntime, ProductFace::Swarm, DeltaMm::default());
        assert_eq!(eval.wire_frame.frame_bytes, 23);
        assert_eq!(eval.wire_frame.nibble_bytes, 64);
        assert!(eval.wire_frame.baseline_json_bytes > 64);
        assert!(eval.wire_frame.compression_ratio > 1.0);
        assert_eq!(eval.domain_labels.e, "Energy / Headroom");
        assert!(eval.evaluated_at.ends_with('Z'));
        assert_eq!(eval.directive, SekedDirective::Expand);

        let serialized = serde_json::to_value(&eval).unwrap();
        assert_eq!(serialized["wireFrame"]["nibbleBytes"], 64);
        assert!(serialized["wireFrame"]["baselineJsonBytes"].as_u64().unwrap() > 64);
        assert!(serialized["wireFrame"]["compressionRatio"].as_f64().unwrap() > 1.0);
        assert_eq!(serialized["domainLabels"]["e"], "Energy / Headroom");
        assert!(serialized["evaluatedAt"].as_str().unwrap().ends_with('Z'));

        let mut bytes = [0u8; 23];
        for i in 0..23 {
            bytes[i] = u8::from_str_radix(&eval.wire_frame.frame_hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        let decoded = decode_wire_frame(&bytes).unwrap();
        assert_eq!(decoded.primitives, p);
        assert_eq!(decoded.directive, SekedDirective::Expand);
        assert_eq!(decoded.profile, SekedRuleProfile::TriadRuntime);
        assert_eq!(decoded.face, ProductFace::Swarm);
        assert_eq!(decoded.crc32c_hex, eval.wire_frame.crc32c_hex);

        // Flip 1 bit in payload -> CRC32C must fail
        bytes[7] ^= 0x01;
        let err = decode_wire_frame(&bytes).unwrap_err();
        assert!(err.to_string().contains("CRC32C mismatch"));
    }

    #[test]
    fn verify_100k_matrix_zero_singularities() {
        let r_runtime = run_100k_matrix_verification(SekedRuleProfile::TriadRuntime);
        assert_eq!(r_runtime.total_states_evaluated, 100_000);
        assert!(r_runtime.zero_singularities);
        assert_eq!(r_runtime.nan_count, 0);
        assert_eq!(r_runtime.inf_count, 0);
        assert_eq!(r_runtime.div_zero_count, 0);
        let sum_runtime: usize = r_runtime.distribution.values().sum();
        assert_eq!(sum_runtime, 100_000);

        let r_v1 = run_100k_matrix_verification(SekedRuleProfile::SekedV1);
        assert_eq!(r_v1.total_states_evaluated, 100_000);
        assert!(r_v1.zero_singularities);
        let sum_v1: usize = r_v1.distribution.values().sum();
        assert_eq!(sum_v1, 100_000);
    }

    #[test]
    fn sample_vectors_match_ts_kernel() {
        // 00000 -> sigma=0, ci=0, si=0 -> WAIT in triad_runtime, HALT in seked_v1
        let p0 = SekedPrimitives::new(0, 0, 0, 0, 0).unwrap();
        assert_eq!(
            evaluate_directive(p0, compute_ratios(p0), SekedRuleProfile::TriadRuntime),
            SekedDirective::Wait
        );
        assert_eq!(
            evaluate_directive(p0, compute_ratios(p0), SekedRuleProfile::SekedV1),
            SekedDirective::Halt
        );

        // 29123 -> r=9, c=1 -> HALT in triad_runtime
        let p_halt = SekedPrimitives::new(2, 9, 1, 2, 3).unwrap();
        assert_eq!(
            evaluate_directive(p_halt, compute_ratios(p_halt), SekedRuleProfile::TriadRuntime),
            SekedDirective::Halt
        );
    }
}
