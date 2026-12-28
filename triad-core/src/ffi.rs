//! C-ABI Foreign Function Interface for `libtriad_core`.
//!
//! Exports deterministic SEKED ratio evaluation, directive classification,
//! 23-byte Int16 CRC32C wire framing, and 100,000-state matrix verification
//! for Go (`cgo`), C/C++ SDKs, and native host integrations.

use std::slice;

use crate::rcpt1330_guard::{evaluate_constant_time_lut, CartridgeInput, Decision};
use crate::seked::{
    compute_ratios, encode_wire_frame, evaluate_directive, run_100k_matrix_verification, DeltaMm,
    ProductFace, SekedPrimitives, SekedRuleProfile,
};

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CSekedState {
    pub e: u8,
    pub r: u8,
    pub c: u8,
    pub d: u8,
    pub s: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CSekedRatios {
    pub sigma: f64,
    pub ci: f64,
    pub si: f64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CSekedMatrixSummary {
    pub total_states: u32,
    pub nan_count: u32,
    pub inf_count: u32,
    pub div_zero_count: u32,
    pub crc32c: u32,
    pub zero_singularities: u8,
}

fn clamp_primitives(state: CSekedState) -> SekedPrimitives {
    SekedPrimitives::clamped(
        state.e as i64,
        state.r as i64,
        state.c as i64,
        state.d as i64,
        state.s as i64,
    )
}

fn decode_profile(profile: u8) -> SekedRuleProfile {
    if profile == 0 {
        SekedRuleProfile::SekedV1
    } else {
        SekedRuleProfile::TriadRuntime
    }
}

/// Evaluates SEKED structural ratios (sigma, CI, SI) for a clamped 0..=9 state vector.
#[no_mangle]
pub extern "C" fn seked_evaluate_ratios(state: CSekedState) -> CSekedRatios {
    let p = clamp_primitives(state);
    let ratios = compute_ratios(p);
    CSekedRatios {
        sigma: ratios.sigma,
        ci: ratios.ci,
        si: ratios.si,
    }
}

/// Evaluates the SEKED directive index (0..=8).
/// `profile`: 0 = `seked_v1`, non-zero = `triad_runtime`.
#[no_mangle]
pub extern "C" fn seked_evaluate_directive(state: CSekedState, profile: u8) -> u8 {
    let p = clamp_primitives(state);
    let ratios = compute_ratios(p);
    evaluate_directive(p, ratios, decode_profile(profile)).index()
}

/// Encodes a 23-byte SEKED Int16 CRC32C wire frame into `out_buf`.
/// Returns 23 on success, or -1 if `out_buf` is null or `out_len < 23`.
///
/// # Safety
/// `out_buf` must be a valid writable pointer to at least `out_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn seked_encode_wire_frame(
    state: CSekedState,
    profile: u8,
    face: u8,
    dx_mm: f64,
    dy_mm: f64,
    dz_mm: f64,
    deadband_suppressed: u8,
    out_buf: *mut u8,
    out_len: usize,
) -> i32 {
    if out_buf.is_null() || out_len < 23 {
        return -1;
    }
    let p = clamp_primitives(state);
    let prof = decode_profile(profile);
    let product_face = ProductFace::from_index(face).unwrap_or(ProductFace::Swarm);
    let ratios = compute_ratios(p);
    let directive = evaluate_directive(p, ratios, prof);
    let delta = DeltaMm {
        dx: if dx_mm.is_finite() { dx_mm } else { 0.0 },
        dy: if dy_mm.is_finite() { dy_mm } else { 0.0 },
        dz: if dz_mm.is_finite() { dz_mm } else { 0.0 },
        deadband_suppressed: deadband_suppressed != 0,
    };
    let (frame, _) = encode_wire_frame(p, ratios, directive, prof, product_face, delta);
    let dst = slice::from_raw_parts_mut(out_buf, 23);
    dst.copy_from_slice(&frame);
    23
}

/// Exhaustively verifies all 100,000 SEKED primitive states (`10^5`) and returns a summary.
#[no_mangle]
pub extern "C" fn seked_run_100k_matrix_check(profile: u8) -> CSekedMatrixSummary {
    let report = run_100k_matrix_verification(decode_profile(profile));
    let crc = u32::from_str_radix(&report.crc32c_hex, 16).unwrap_or(0);
    CSekedMatrixSummary {
        total_states: report.total_states_evaluated as u32,
        nan_count: report.nan_count as u32,
        inf_count: report.inf_count as u32,
        div_zero_count: report.div_zero_count as u32,
        crc32c: crc,
        zero_singularities: if report.zero_singularities { 1 } else { 0 },
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CRcpt1330Verdict {
    /// 0 = ALLOW, 1 = BLOCK, 2 = ESCALATE
    pub decision: u8,
    pub violation_bitmask: u32,
}

/// Evaluates the RCPT-1330 48-byte constant-time bitwise LUT guard over C-ABI.
#[no_mangle]
pub extern "C" fn rcpt1330_evaluate_lut(
    cache_miss_rate: f64,
    page_fault_count: f64,
    producer_heartbeat_timeout: u8,
) -> CRcpt1330Verdict {
    let input = CartridgeInput {
        cache_miss_rate,
        page_fault_count,
        producer_heartbeat_timeout: producer_heartbeat_timeout != 0,
        ..Default::default()
    };
    let v = evaluate_constant_time_lut(&input);
    let decision = match v.decision {
        Decision::Allow => 0,
        Decision::Block => 1,
        Decision::Escalate => 2,
    };
    CRcpt1330Verdict {
        decision,
        violation_bitmask: v.violation_bitmask,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seked::{decode_wire_frame, SekedDirective};

    #[test]
    fn ffi_ratios_and_directive_match_rust_kernel() {
        let exec_state = CSekedState { e: 7, r: 2, c: 8, d: 6, s: 8 };
        let ratios = seked_evaluate_ratios(exec_state);
        assert!((ratios.sigma - 4.3333).abs() < 1e-4);
        assert_eq!(seked_evaluate_directive(exec_state, 1), SekedDirective::Execute.index());

        let expand_state = CSekedState { e: 5, r: 1, c: 8, d: 5, s: 8 };
        assert_eq!(seked_evaluate_directive(expand_state, 1), SekedDirective::Expand.index());

        let halt_state = CSekedState { e: 1, r: 9, c: 1, d: 1, s: 2 };
        assert_eq!(seked_evaluate_directive(halt_state, 1), SekedDirective::Halt.index());
    }

    #[test]
    fn ffi_wire_frame_roundtrips() {
        let state = CSekedState { e: 5, r: 1, c: 8, d: 5, s: 8 };
        let mut buf = [0u8; 23];
        let written = unsafe {
            seked_encode_wire_frame(state, 1, 2, 0.24, -0.11, 0.18, 0, buf.as_mut_ptr(), buf.len())
        };
        assert_eq!(written, 23);
        let decoded = decode_wire_frame(&buf).expect("valid 23B frame");
        assert_eq!(decoded.directive, SekedDirective::Expand);
        assert_eq!(decoded.face, ProductFace::Spatial);

        // Null/short buffer guard
        let err = unsafe {
            seked_encode_wire_frame(state, 1, 0, 0.0, 0.0, 0.0, 0, std::ptr::null_mut(), 0)
        };
        assert_eq!(err, -1);
    }

    #[test]
    fn ffi_100k_matrix_zero_singularities() {
        let summary = seked_run_100k_matrix_check(1);
        assert_eq!(summary.total_states, 100_000);
        assert_eq!(summary.nan_count, 0);
        assert_eq!(summary.inf_count, 0);
        assert_eq!(summary.div_zero_count, 0);
        assert_eq!(summary.zero_singularities, 1);
        assert_ne!(summary.crc32c, 0);
    }
}
