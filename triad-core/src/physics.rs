use serde::{Deserialize, Serialize};

use crate::TriadCoreError;

pub const MASS_KG: f64 = 1.25;
pub const GAMMA: f64 = 4.2;
pub const SPRING_K: f64 = 14.0;
pub const DEADBAND_MM: f64 = 0.8;
pub const DRIFT_RESET_MM: f64 = 15.0;
pub const CONFIDENCE_DECAY_MS: u64 = 400;
pub const RING_BUFFER_CAPACITY: usize = 24;
pub const SCENE_SCALE_MM: f64 = 100.0;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhysicsThresholds {
    pub deadband_mm: f64,
    pub drift_reset_mm: f64,
    pub decay_gate_ms: u64,
    pub deadband_enabled: bool,
    pub priority_dropper_enabled: bool,
}

impl Default for PhysicsThresholds {
    fn default() -> Self {
        Self {
            deadband_mm: DEADBAND_MM,
            drift_reset_mm: DRIFT_RESET_MM,
            decay_gate_ms: CONFIDENCE_DECAY_MS,
            deadband_enabled: true,
            priority_dropper_enabled: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SensorInput {
    pub node_id: String,
    #[serde(default)]
    pub label: Option<String>,
    pub p_real: [f64; 3],
    #[serde(default)]
    pub is_impulse: bool,
    #[serde(default)]
    pub signal_age_ms: u64,
    #[serde(default)]
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeState {
    pub id: String,
    pub label: String,
    pub p_real: [f64; 3],
    pub p_pred: [f64; 3],
    pub vel: [f64; 3],
    pub deviation_mm: f64,
    pub drift_mm: f64,
    pub kinetic_energy: f64,
    pub signal_age_ms: u64,
    pub deadband_suppressed: bool,
    pub reset_to_real: bool,
    pub confidence_decay_active: bool,
    pub actuation_locked: bool,
    pub confidence: f64,
    pub dirty: bool,
    pub octree_cell: String,
    pub last_tx_ms: u64,
}

impl NodeState {
    pub fn new(id: impl Into<String>, label: impl Into<String>, p_initial: [f64; 3], timestamp_ms: u64) -> Self {
        let id = id.into();
        let label = label.into();
        let octree_cell = compute_octree_cell(p_initial);
        Self {
            id,
            label,
            p_real: p_initial,
            p_pred: p_initial,
            vel: [0.0, 0.0, 0.0],
            deviation_mm: 0.0,
            drift_mm: 0.0,
            kinetic_energy: 0.0,
            signal_age_ms: 0,
            deadband_suppressed: true,
            reset_to_real: false,
            confidence_decay_active: false,
            actuation_locked: false,
            confidence: 1.0,
            dirty: false,
            octree_cell,
            last_tx_ms: timestamp_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RingBufferSlot {
    pub slot_index: usize,
    pub node_id: String,
    #[serde(rename = "energy")]
    pub kinetic_energy: f64,
    pub deviation_mm: f64,
    pub is_impulse: bool,
    pub accepted: bool,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DropperOutcome {
    pub retained: Vec<RingBufferSlot>,
    pub dropped_ambient_count: usize,
    pub ring_buffer_capacity: usize,
    pub ring_buffer_used: usize,
}

#[inline]
pub fn distance_mm(a: [f64; 3], b: [f64; 3]) -> f64 {
    let dx = a[0] - b[0];
    let dy = a[1] - b[1];
    let dz = a[2] - b[2];
    (dx * dx + dy * dy + dz * dz).sqrt() * SCENE_SCALE_MM
}

#[inline]
pub fn compute_octree_cell(p: [f64; 3]) -> String {
    let ox = if p[0] >= 0.0 { '1' } else { '0' };
    let oy = if p[1] >= 1.2 { '1' } else { '0' };
    let oz = if p[2] >= 0.0 { '1' } else { '0' };
    format!("OCT-{}{}{}", ox, oy, oz)
}

#[inline]
fn round_to(val: f64, decimals: i32) -> f64 {
    let factor = 10_f64.powi(decimals);
    (val * factor).round() / factor
}

/// Integrates a single node's Kelvin-Voigt visco-elastic predictive twin against real external telemetry.
/// Zero synthetic wave generation occurs inside this function.
pub fn step_node(
    state: &NodeState,
    sensor_input: &SensorInput,
    dt_sec: f64,
    signal_age_ms: u64,
    thresholds: &PhysicsThresholds,
) -> Result<NodeState, TriadCoreError> {
    if !dt_sec.is_finite() || dt_sec <= 0.0 {
        return Err(TriadCoreError::InvalidPhysicsInput(format!(
            "dt_sec must be finite and > 0, got {}",
            dt_sec
        )));
    }
    for (idx, coord) in sensor_input.p_real.iter().enumerate() {
        if !coord.is_finite() {
            return Err(TriadCoreError::InvalidPhysicsInput(format!(
                "non-finite p_real[{}] for node {}",
                idx, sensor_input.node_id
            )));
        }
    }

    let dt = dt_sec.clamp(0.001, 0.25);
    let p_real = sensor_input.p_real;

    let mut vx = state.vel[0];
    let mut vy = state.vel[1];
    let mut vz = state.vel[2];

    let confidence_decay_active = signal_age_ms > thresholds.decay_gate_ms;
    let actuation_locked = confidence_decay_active;

    if confidence_decay_active {
        let decay_factor = (-6.5 * dt).exp();
        vx *= decay_factor;
        vy *= decay_factor;
        vz *= decay_factor;
    } else {
        let dx = p_real[0] - state.p_pred[0];
        let dy = p_real[1] - state.p_pred[1];
        let dz = p_real[2] - state.p_pred[2];

        let fx = SPRING_K * dx - GAMMA * vx;
        let fy = SPRING_K * dy - GAMMA * vy;
        let fz = SPRING_K * dz - GAMMA * vz;

        vx += (fx / MASS_KG) * dt;
        vy += (fy / MASS_KG) * dt;
        vz += (fz / MASS_KG) * dt;
    }

    let mut p_pred = [
        state.p_pred[0] + vx * dt,
        state.p_pred[1] + vy * dt,
        state.p_pred[2] + vz * dt,
    ];

    let drift_mm = distance_mm(p_real, p_pred);
    let reset_to_real = drift_mm > thresholds.drift_reset_mm && !confidence_decay_active;

    if reset_to_real {
        p_pred = p_real;
        vx *= 0.25;
        vy *= 0.25;
        vz *= 0.25;
    }

    let deviation_mm = if reset_to_real {
        drift_mm
    } else {
        distance_mm(p_real, p_pred)
    };

    let speed_sq = vx * vx + vy * vy + vz * vz;
    let kinetic_energy = round_to(0.5 * MASS_KG * (speed_sq + (deviation_mm / 10.0).powi(2)), 4);

    let deadband_suppressed =
        thresholds.deadband_enabled && (deviation_mm <= thresholds.deadband_mm) && !reset_to_real;
    let dirty = !deadband_suppressed;

    let confidence = if confidence_decay_active {
        (state.confidence * 0.92).max(0.05)
    } else {
        1.0
    };

    let last_tx_ms = if dirty && sensor_input.timestamp_ms > 0 {
        sensor_input.timestamp_ms
    } else {
        state.last_tx_ms
    };

    Ok(NodeState {
        id: state.id.clone(),
        label: sensor_input
            .label
            .clone()
            .unwrap_or_else(|| state.label.clone()),
        p_real,
        p_pred,
        vel: [vx, vy, vz],
        deviation_mm: round_to(deviation_mm, 3),
        drift_mm: round_to(drift_mm, 3),
        kinetic_energy,
        signal_age_ms,
        deadband_suppressed,
        reset_to_real,
        confidence_decay_active,
        actuation_locked,
        confidence: round_to(confidence, 4),
        dirty,
        octree_cell: compute_octree_cell(p_pred),
        last_tx_ms,
    })
}

/// 24-Slot Priority-Weighted Dropper:
/// Deterministically orders candidates by `(is_impulse DESC, kinetic_energy DESC, node_id ASC)`
/// and retains at most `capacity` (24) slots, counting evicted overflow packets.
pub fn run_priority_dropper(
    mut candidates: Vec<RingBufferSlot>,
    capacity: usize,
    priority_enabled: bool,
) -> DropperOutcome {
    let cap = if capacity == 0 {
        RING_BUFFER_CAPACITY
    } else {
        capacity
    };

    if priority_enabled {
        candidates.sort_by(|a, b| {
            b.is_impulse
                .cmp(&a.is_impulse)
                .then_with(|| {
                    b.kinetic_energy
                        .partial_cmp(&a.kinetic_energy)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.node_id.cmp(&b.node_id))
        });
    }

    let total = candidates.len();
    let dropped_ambient_count = total.saturating_sub(cap);

    let retained: Vec<RingBufferSlot> = candidates
        .into_iter()
        .take(cap)
        .enumerate()
        .map(|(idx, mut slot)| {
            slot.slot_index = idx;
            slot.accepted = true;
            slot
        })
        .collect();

    let ring_buffer_used = retained.len();

    DropperOutcome {
        retained,
        dropped_ambient_count,
        ring_buffer_capacity: cap,
        ring_buffer_used,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadband_suppresses_within_0_8mm() {
        let initial = NodeState::new("node-01", "Triad-Node-01", [1.0, 1.0, 1.0], 1000);
        // 0.005 scene units * 100 = 0.5mm <= 0.8mm deadband
        let input = SensorInput {
            node_id: "node-01".to_string(),
            label: None,
            p_real: [1.005, 1.0, 1.0],
            is_impulse: false,
            signal_age_ms: 16,
            timestamp_ms: 1016,
        };
        let next = step_node(&initial, &input, 0.016, 16, &PhysicsThresholds::default()).unwrap();
        assert!(next.deviation_mm <= DEADBAND_MM);
        assert!(next.deadband_suppressed);
        assert!(!next.dirty);
        assert!(!next.reset_to_real);
        assert_eq!(next.last_tx_ms, 1000);
    }

    #[test]
    fn deadband_emits_dirty_beyond_0_8mm() {
        let initial = NodeState::new("node-01", "Triad-Node-01", [1.0, 1.0, 1.0], 1000);
        // 0.02 scene units * 100 = 2.0mm (> 0.8mm, <= 15.0mm)
        let input = SensorInput {
            node_id: "node-01".to_string(),
            label: None,
            p_real: [1.02, 1.0, 1.0],
            is_impulse: false,
            signal_age_ms: 16,
            timestamp_ms: 1016,
        };
        let next = step_node(&initial, &input, 0.016, 16, &PhysicsThresholds::default()).unwrap();
        assert!(next.deviation_mm > DEADBAND_MM);
        assert!(!next.deadband_suppressed);
        assert!(next.dirty);
        assert!(!next.reset_to_real);
        assert_eq!(next.last_tx_ms, 1016);
    }

    #[test]
    fn drift_reset_triggers_above_15mm() {
        let mut initial = NodeState::new("node-02", "Triad-Node-02", [0.0, 0.0, 0.0], 1000);
        initial.vel = [2.0, -1.0, 0.4];
        // 0.22 scene units * 100 = 22.0mm > 15.0mm drift reset
        let input = SensorInput {
            node_id: "node-02".to_string(),
            label: None,
            p_real: [0.22, 0.0, 0.0],
            is_impulse: true,
            signal_age_ms: 16,
            timestamp_ms: 1016,
        };
        let next = step_node(&initial, &input, 0.016, 16, &PhysicsThresholds::default()).unwrap();
        assert!(next.drift_mm > DRIFT_RESET_MM);
        assert!(next.reset_to_real);
        assert!(!next.deadband_suppressed);
        assert!(next.dirty);
        assert_eq!(next.p_pred, input.p_real);
        // Velocity damped by 0.25 after Kelvin-Voigt step
        assert!(next.vel[0].abs() < 1.0);
    }

    #[test]
    fn confidence_decay_activates_above_400ms_and_locks_actuation() {
        let mut initial = NodeState::new("node-03", "Triad-Node-03", [0.0, 0.0, 0.0], 1000);
        initial.vel = [1.0, 1.0, 1.0];
        let input = SensorInput {
            node_id: "node-03".to_string(),
            label: None,
            p_real: [0.5, 0.0, 0.0], // Large offset would normally reset, but decay gate locks actuation
            is_impulse: false,
            signal_age_ms: 450,
            timestamp_ms: 1450,
        };
        let next = step_node(&initial, &input, 0.02, 450, &PhysicsThresholds::default()).unwrap();
        assert!(next.confidence_decay_active);
        assert!(next.actuation_locked);
        assert!(!next.reset_to_real);
        assert!((next.confidence - 0.92).abs() < 1e-6);
        let expected_v = (-6.5 * 0.02_f64).exp();
        assert!((next.vel[0] - expected_v).abs() < 1e-6);

        // Repeated blackout steps floor confidence at 0.05
        let mut cur = next;
        for step in 0..60 {
            cur = step_node(&cur, &input, 0.02, 450 + step * 20, &PhysicsThresholds::default()).unwrap();
        }
        assert!((cur.confidence - 0.05).abs() < 1e-6);
        assert!(cur.vel[0].abs() < 1e-3);
    }

    #[test]
    fn priority_dropper_keeps_top_24_deterministically() {
        let mut candidates = Vec::new();
        // 36 ambient low-energy packets
        for i in 0..36 {
            candidates.push(RingBufferSlot {
                slot_index: i,
                node_id: format!("ambient-{:02}", 36 - i),
                kinetic_energy: 0.05 + (i as f64) * 0.001,
                deviation_mm: 1.2,
                is_impulse: false,
                accepted: false,
                timestamp_ms: 2000,
            });
        }
        // 4 critical impulse packets with lower or mixed energy
        for j in 0..4 {
            candidates.push(RingBufferSlot {
                slot_index: 36 + j,
                node_id: format!("impulse-{:02}", j),
                kinetic_energy: 0.01 + (j as f64) * 0.1,
                deviation_mm: 2.5,
                is_impulse: true,
                accepted: false,
                timestamp_ms: 2000,
            });
        }

        let outcome = run_priority_dropper(candidates, RING_BUFFER_CAPACITY, true);
        assert_eq!(outcome.ring_buffer_used, 24);
        assert_eq!(outcome.dropped_ambient_count, 16);
        // First 4 slots must all be impulse packets ordered by kinetic_energy DESC
        for k in 0..4 {
            assert!(outcome.retained[k].is_impulse);
            assert_eq!(outcome.retained[k].slot_index, k);
        }
        assert_eq!(outcome.retained[0].node_id, "impulse-03");
        assert_eq!(outcome.retained[3].node_id, "impulse-00");
        // Tie-breaker test: equal energy & impulse status sorts by node_id ASC
        let tie_candidates = vec![
            RingBufferSlot {
                slot_index: 0,
                node_id: "node-b".to_string(),
                kinetic_energy: 1.0,
                deviation_mm: 1.5,
                is_impulse: false,
                accepted: false,
                timestamp_ms: 1,
            },
            RingBufferSlot {
                slot_index: 1,
                node_id: "node-a".to_string(),
                kinetic_energy: 1.0,
                deviation_mm: 1.5,
                is_impulse: false,
                accepted: false,
                timestamp_ms: 1,
            },
        ];
        let tie_out = run_priority_dropper(tie_candidates, RING_BUFFER_CAPACITY, true);
        assert_eq!(tie_out.retained[0].node_id, "node-a");
        assert_eq!(tie_out.retained[1].node_id, "node-b");

        let json_val = serde_json::to_value(&tie_out.retained[0]).unwrap();
        assert_eq!(json_val.get("energy").and_then(|v| v.as_f64()), Some(1.0));
        assert!(json_val.get("kineticEnergy").is_none());
    }
}
