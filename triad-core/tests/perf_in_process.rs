//! In-process bare-metal release benchmark isolating pure Rust Kelvin-Voigt physics +
//! 24-slot priority dropper + Sparse-Dirty BLAKE3 Merkle DAG from JSON-RPC stdio IPC.

use std::time::Instant;
use triad_core::merkle::SparseMerkleDag;
use triad_core::physics::{
    run_priority_dropper, step_node, NodeState, PhysicsThresholds, RingBufferSlot, SensorInput,
    RING_BUFFER_CAPACITY,
};

#[test]
fn bench_in_process_100_to_5000_nodes() {
    let thresholds = PhysicsThresholds::default();
    let dt_sec = 1.0 / 60.0;

    println!("\n=== IN-PROCESS COMPILED RUST RELEASE BENCHMARK (ZERO JSON / ZERO STDIO IPC) ===");
    println!(
        "{:>8} | {:>10} | {:>10} | {:>10} | {:>9} | {:>6} | {:>9}",
        "Nodes", "Physics ms", "Merkle ms", "Total ms", "Eff. Hz", "60Hz?", "HashSkip%"
    );
    println!("{}", "-".repeat(78));

    for &count in &[100usize, 500, 1000, 2500, 5000] {
        let base_positions: Vec<[f64; 3]> = (0..count)
            .map(|i| [(i % 50) as f64 * 0.2, 0.5, (i / 50) as f64 * 0.2])
            .collect();
        let mut states: Vec<NodeState> = (0..count)
            .map(|i| {
                let id = format!("n-{i}");
                NodeState::new(id.clone(), id, base_positions[i], 1_000)
            })
            .collect();
        let mut dag = SparseMerkleDag::new();
        dag.update(&states);

        let frames = 20usize;
        let mut phys_total_ms = 0.0f64;
        let mut merkle_total_ms = 0.0f64;
        let mut last_skip_pct = 0.0f64;

        for f in 1..=frames {
            let ts = 1_000 + (f as u64) * 16;

            let t0 = Instant::now();
            let mut next_states = Vec::with_capacity(count);
            let mut candidates = Vec::new();

            for (i, st) in states.iter().enumerate() {
                let dirty_move = i % 20 == 0; // 5% active maneuver (4.0mm > 0.8mm), 95% ambient vibration (±0.2mm <= 0.8mm)
                let base = base_positions[i];
                let offset = if dirty_move {
                    0.04 * (f as f64)
                } else {
                    0.002 * (f as f64 * 0.7).sin()
                };
                let input = SensorInput {
                    node_id: st.id.clone(),
                    label: None,
                    p_real: [base[0] + offset, base[1], base[2]],
                    is_impulse: false,
                    signal_age_ms: 16,
                    timestamp_ms: ts,
                };
                let stepped = step_node(st, &input, dt_sec, 16, &thresholds).expect("valid step");
                if !stepped.deadband_suppressed {
                    candidates.push(RingBufferSlot {
                        slot_index: 0,
                        node_id: stepped.id.clone(),
                        kinetic_energy: stepped.kinetic_energy,
                        deviation_mm: stepped.deviation_mm,
                        is_impulse: false,
                        accepted: false,
                        timestamp_ms: ts,
                    });
                }
                next_states.push(stepped);
            }
            let _dropper = run_priority_dropper(candidates, RING_BUFFER_CAPACITY, true);
            phys_total_ms += t0.elapsed().as_secs_f64() * 1000.0;

            let t1 = Instant::now();
            let rep = dag.update(&next_states);
            merkle_total_ms += t1.elapsed().as_secs_f64() * 1000.0;
            last_skip_pct = rep.hash_skip_pct;

            states = next_states;
        }

        let avg_phys = phys_total_ms / frames as f64;
        let avg_merkle = merkle_total_ms / frames as f64;
        let avg_total = avg_phys + avg_merkle;
        let eff_hz = 1000.0 / avg_total.max(0.001);
        let within_60 = if avg_total <= 16.67 { "YES" } else { "NO" };

        println!(
            "{:>8} | {:>10.3} | {:>10.3} | {:>10.3} | {:>9.1} | {:>6} | {:>8.1}%",
            count, avg_phys, avg_merkle, avg_total, eff_hz, within_60, last_skip_pct
        );
        assert!(avg_total.is_finite());
    }
}
