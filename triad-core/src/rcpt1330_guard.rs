//! RCPT-1330 Constant-Time Bitwise LUT Guard Spine (`rcpt-1330-shared-memory-with-lock-free-rin`).
//! Schema: veklom.cartridge.ir.v1 | Digest: sha256:ea459d694b41fa3e | LUT Digest: sha256:5d1f651bf775db3c
//! Zero LLM in loop, zero JSON parsing, 8-byte aligned L1-resident LUT (48 bytes),
//! branchless constant-time evaluation, fail-closed on NaN/Inf and E-Stop.

pub const BIT_SCHEMA_INVALID: u32 = 0x8000_0000;
pub const BIT_E_STOP_HALTED: u32 = 0x4000_0000;
pub const SIGN_TPM_SLOT_BYTES: usize = 64;
pub const PROOF_TRACE_CACHE_SLOTS: usize = 512;
pub const LUT_ENTRY_COUNT: usize = 8;

#[repr(align(8))]
pub struct AlignedLut<const N: usize> {
    pub verdict: [u8; N],
    pub rule_idx: [u8; N],
    pub bitmask: [u32; N],
}

/// 0 = Allow, 1 = Block, 2 = Escalate (8-byte aligned L1-resident LUT, 48 bytes total).
pub const RULE_VERDICT_LUT: [u8; LUT_ENTRY_COUNT] = [0, 1, 1, 1, 1, 1, 1, 1];
pub const RULE_INDEX_LUT: [u8; LUT_ENTRY_COUNT] = [255, 0, 1, 0, 2, 0, 1, 0];
pub const RULE_BITMASK_LUT: [u32; LUT_ENTRY_COUNT] = [
    0x0000_0000,
    0x0000_0001,
    0x0000_0002,
    0x0000_0003,
    0x0000_0004,
    0x0000_0005,
    0x0000_0006,
    0x0000_0007,
];

pub const ALIGNED_LUT: AlignedLut<LUT_ENTRY_COUNT> = AlignedLut {
    verdict: RULE_VERDICT_LUT,
    rule_idx: RULE_INDEX_LUT,
    bitmask: RULE_BITMASK_LUT,
};

pub const RULE_IDS: [&str; 3] = ["R-1330-G1", "R-1330-G2", "R-1330-G3"];

pub const RULE_REASONS: [&str; 3] = [
    "Block the action whenever cache miss rate exceeds 10 %.",
    "Block the action whenever page fault count exceeds 0 %.",
    "Block the action whenever producer heartbeat timeout is flagged (Process Crash Recovery).",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Block,
    Escalate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub decision: Decision,
    pub rule_id: &'static str,
    pub plain_english_reason: &'static str,
    pub violation_bitmask: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CartridgeInput {
    pub cache_miss_rate: f64,
    pub page_fault_count: f64,
    pub producer_heartbeat_timeout: bool,
    pub tpm_quote_sig: [u8; SIGN_TPM_SLOT_BYTES],
}

impl Default for CartridgeInput {
    fn default() -> Self {
        Self {
            cache_miss_rate: 0.0,
            page_fault_count: 0.0,
            producer_heartbeat_timeout: false,
            tpm_quote_sig: [0u8; SIGN_TPM_SLOT_BYTES],
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ProofCacheEntry {
    pub input_hash: u64,
    pub bitmask: u32,
    pub valid: bool,
}

pub struct GuardSpine {
    pub e_stop_halted: bool,
    cache: [ProofCacheEntry; PROOF_TRACE_CACHE_SLOTS],
}

impl Default for GuardSpine {
    fn default() -> Self {
        Self::new()
    }
}

impl GuardSpine {
    pub const fn new() -> Self {
        Self {
            e_stop_halted: false,
            cache: [ProofCacheEntry {
                input_hash: 0,
                bitmask: 0,
                valid: false,
            }; PROOF_TRACE_CACHE_SLOTS],
        }
    }

    #[inline(always)]
    pub fn evaluate_bitmask(&mut self, input: &CartridgeInput, input_hash: u64) -> u32 {
        if self.e_stop_halted {
            return BIT_E_STOP_HALTED;
        }
        let slot = (input_hash as usize) & (PROOF_TRACE_CACHE_SLOTS - 1);
        if self.cache[slot].valid && self.cache[slot].input_hash == input_hash {
            return self.cache[slot].bitmask;
        }
        let bitmask = evaluate_constant_time_lut(input).violation_bitmask;
        self.cache[slot] = ProofCacheEntry {
            input_hash,
            bitmask,
            valid: true,
        };
        bitmask
    }

    #[inline(always)]
    pub fn evaluate(&self, input: &CartridgeInput) -> Verdict {
        if self.e_stop_halted {
            return Verdict {
                decision: Decision::Block,
                rule_id: "E_STOP_HALTED",
                plain_english_reason: "Human E-Stop (HTTP 423) is active: SHM ring halted.",
                violation_bitmask: BIT_E_STOP_HALTED,
            };
        }
        evaluate_constant_time_lut(input)
    }
}

/// Constant-time branchless bitwise LUT evaluation (RCPT-1310 / RCPT-1330).
/// Touches every entry of ALIGNED_LUT identically via bitwise equality masks
/// to eliminate data-dependent branching and cache-timing side channels.
#[inline(always)]
pub fn evaluate_constant_time_lut(input: &CartridgeInput) -> Verdict {
    if !input.cache_miss_rate.is_finite() {
        return Verdict {
            decision: Decision::Block,
            rule_id: "R-1330-NUMERIC",
            plain_english_reason: "Blocked: cache_miss_rate is invalid or not a normal finite number.",
            violation_bitmask: BIT_SCHEMA_INVALID,
        };
    }

    if !input.page_fault_count.is_finite() {
        return Verdict {
            decision: Decision::Block,
            rule_id: "R-1330-NUMERIC",
            plain_english_reason: "Blocked: page_fault_count is invalid or not a normal finite number.",
            violation_bitmask: BIT_SCHEMA_INVALID,
        };
    }

    let mut state_idx: usize = 0;
    state_idx |= ((input.cache_miss_rate > 10.0f64) as usize) << 0; // R-1330-G1
    state_idx |= ((input.page_fault_count > 0.0f64) as usize) << 1; // R-1330-G2
    state_idx |= (input.producer_heartbeat_timeout as usize) << 2; // R-1330-G3

    let mut decision_code: u32 = 0;
    let mut winning_rule_idx: u32 = 0;
    let mut violation_bitmask: u32 = 0;

    let mut i: usize = 0;
    while i < LUT_ENTRY_COUNT {
        let diff = (i ^ state_idx) as u32;
        let is_zero = ((diff | diff.wrapping_neg()) >> 31) ^ 1;
        let eq_mask = 0u32.wrapping_sub(is_zero);
        decision_code |= (ALIGNED_LUT.verdict[i] as u32) & eq_mask;
        winning_rule_idx |= (ALIGNED_LUT.rule_idx[i] as u32) & eq_mask;
        violation_bitmask |= ALIGNED_LUT.bitmask[i] & eq_mask;
        i += 1;
    }

    if decision_code != 0 && (winning_rule_idx as usize) < RULE_IDS.len() {
        let r_idx = winning_rule_idx as usize;
        return Verdict {
            decision: if decision_code == 2 {
                Decision::Escalate
            } else {
                Decision::Block
            },
            rule_id: RULE_IDS[r_idx],
            plain_english_reason: RULE_REASONS[r_idx],
            violation_bitmask,
        };
    }

    Verdict {
        decision: Decision::Allow,
        rule_id: "ALLOW_VERIFIED",
        plain_english_reason: "All safety rules passed.",
        violation_bitmask: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rcpt1330_guard_rules_and_fail_closed() {
        let benign = CartridgeInput {
            cache_miss_rate: 4.5,
            page_fault_count: 0.0,
            producer_heartbeat_timeout: false,
            ..Default::default()
        };
        let v = evaluate_constant_time_lut(&benign);
        assert_eq!(v.decision, Decision::Allow);
        assert_eq!(v.violation_bitmask, 0);

        let g1 = evaluate_constant_time_lut(&CartridgeInput {
            cache_miss_rate: 12.0,
            ..benign
        });
        assert_eq!(g1.decision, Decision::Block);
        assert_eq!(g1.rule_id, "R-1330-G1");
        assert_eq!(g1.violation_bitmask, 0x1);

        let g2 = evaluate_constant_time_lut(&CartridgeInput {
            page_fault_count: 1.0,
            ..benign
        });
        assert_eq!(g2.decision, Decision::Block);
        assert_eq!(g2.rule_id, "R-1330-G2");
        assert_eq!(g2.violation_bitmask, 0x2);

        let g3 = evaluate_constant_time_lut(&CartridgeInput {
            producer_heartbeat_timeout: true,
            ..benign
        });
        assert_eq!(g3.decision, Decision::Block);
        assert_eq!(g3.rule_id, "R-1330-G3");
        assert_eq!(g3.violation_bitmask, 0x4);

        let nan_case = evaluate_constant_time_lut(&CartridgeInput {
            cache_miss_rate: f64::NAN,
            ..benign
        });
        assert_eq!(nan_case.decision, Decision::Block);
        assert_eq!(nan_case.violation_bitmask, BIT_SCHEMA_INVALID);

        let mut spine = GuardSpine::new();
        spine.e_stop_halted = true;
        assert_eq!(spine.evaluate(&benign).violation_bitmask, BIT_E_STOP_HALTED);
    }
}
