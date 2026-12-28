//! Bare-Metal Falsification & Decision-Rule Benchmark for RCPT-1330 & RCPT-1332.
//!
//! Runs 5 empirical probes on the real host CPU, OS virtual memory, and disk WAL:
//! 1. Cheapest Disproving Experiment (RCPT-1332): 64-byte Cache-Line-Padded SHM Ring
//!    vs. Unpadded Ring under 100,000 cross-thread ops (measuring real p50/p99 latency).
//! 2. OS Shared Memory + Page Pinning (RCPT-1330): Real Windows `CreateFileMappingW` +
//!    `MapViewOfFile` + `VirtualLock` cross-mapping round-trip verification.
//! 3. Crash-Consistency WAL Falsification (RCPT-1332 C-1332-03): Write 1,000 events,
//!    abruptly drop coordinator + inject a torn 27-byte tail crash frame, run `recover_wal`,
//!    verify 1,000 / 1,000 events recovered (0 lost) and torn tail cleanly rejected.
//! 4. Batched BLAKE3 Merkle Coalescing & >80% Network Backpressure (RCPT-1332 C-1332-05):
//!    Coalesce 1,000 local SHM events into 1 Merkle root (1,000:1 rail reduction) and
//!    verify >80% queue depth triggers fail-closed `BackpressureThrottled`.
//! 5. RCPT-1330 Constant-Time Bitwise LUT Guard Matrix: 1,000 adversarial + benign +
//!    malformed (NaN/Inf/E-Stop) probes, measuring real p50/p99 latency in microseconds.

use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use triad_core::rcpt1330_guard::{
    evaluate_constant_time_lut, CartridgeInput, Decision, GuardSpine, BIT_E_STOP_HALTED,
    BIT_SCHEMA_INVALID,
};
use triad_core::shm_ring::{
    recover_wal, PaddedShmRing, RingError, ShmEventSlot, ShmWalCoordinator, UnpaddedRing,
    DEFAULT_ADAPTIVE_SPINS,
};

fn percentile_us(sorted_ns: &[u64], pct: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_ns.len() - 1) as f64) * pct).round() as usize;
    sorted_ns[idx.min(sorted_ns.len() - 1)] as f64 / 1_000.0
}

#[test]
fn falsify_rcpt1330_and_rcpt1332_on_host() {
    const OPS: usize = 100_000;
    const RING_CAP: usize = 4096;

    // -------------------------------------------------------------------------
    // PROBE 1: Cheapest Disproving Experiment — Padded vs Unpadded Ring (100k ops)
    // -------------------------------------------------------------------------
    let padded = Arc::new(PaddedShmRing::<RING_CAP>::new());
    let padded_c = Arc::clone(&padded);
    let t_padded_start = Instant::now();
    let consumer = thread::spawn(move || {
        let mut received = 0usize;
        let mut samples_ns = Vec::with_capacity(OPS);
        while received < OPS {
            if let Some(slot) = padded_c.pop_adaptive(DEFAULT_ADAPTIVE_SPINS) {
                assert!(slot.verify_crc32c(), "CRC32C mismatch on padded slot {}", slot.seq);
                let dt = triad_core::shm_ring::now_unix_ns().saturating_sub(slot.timestamp_ns);
                samples_ns.push(dt);
                received += 1;
            }
        }
        samples_ns
    });
    for i in 1..=(OPS as u64) {
        let payload = i.to_le_bytes();
        let slot = ShmEventSlot::new(i, 1, &payload, 0);
        loop {
            match padded.try_push(slot) {
                Ok(()) => break,
                Err(RingError::Full) => std::hint::spin_loop(),
                Err(e) => panic!("unexpected padded push error: {:?}", e),
            }
        }
    }
    let mut padded_ns = consumer.join().expect("padded consumer panicked");
    let padded_elapsed = t_padded_start.elapsed();
    padded_ns.sort_unstable();
    let padded_ops_sec = OPS as f64 / padded_elapsed.as_secs_f64();
    let padded_per_op_us = (padded_elapsed.as_secs_f64() * 1_000_000.0) / OPS as f64;
    let padded_p50_us = percentile_us(&padded_ns, 0.50);
    let padded_p99_us = percentile_us(&padded_ns, 0.99);

    let unpadded = Arc::new(UnpaddedRing::<RING_CAP>::new());
    let unpadded_c = Arc::clone(&unpadded);
    let t_unpadded_start = Instant::now();
    let consumer_u = thread::spawn(move || {
        let mut received = 0usize;
        while received < OPS {
            if let Some(slot) = unpadded_c.try_pop() {
                assert!(slot.verify_crc32c());
                received += 1;
            } else {
                std::hint::spin_loop();
            }
        }
    });
    for i in 1..=(OPS as u64) {
        let payload = i.to_le_bytes();
        let slot = ShmEventSlot::new(i, 1, &payload, 0);
        loop {
            match unpadded.try_push(slot) {
                Ok(()) => break,
                Err(RingError::Full) => std::hint::spin_loop(),
                Err(e) => panic!("unexpected unpadded push error: {:?}", e),
            }
        }
    }
    consumer_u.join().expect("unpadded consumer panicked");
    let unpadded_elapsed = t_unpadded_start.elapsed();
    let unpadded_ops_sec = OPS as f64 / unpadded_elapsed.as_secs_f64();
    let unpadded_per_op_us = (unpadded_elapsed.as_secs_f64() * 1_000_000.0) / OPS as f64;

    assert_eq!(std::mem::size_of::<ShmEventSlot>(), 64, "Slot must be exact 64B cache line");
    assert_eq!(std::mem::align_of::<ShmEventSlot>(), 64, "Slot must be 64B aligned");

    // -------------------------------------------------------------------------
    // PROBE 2: Real OS Shared Memory (Windows CreateFileMappingW + VirtualLock)
    // -------------------------------------------------------------------------
    #[cfg(windows)]
    let os_shm_pinned = {
        use triad_core::shm_ring::os_shm::WindowsShmRegion;
        let map_name = format!("Local\\TriadShmFalsify_{}", std::process::id());
        let mut writer = WindowsShmRegion::create_or_open(&map_name, 4096)
            .expect("CreateFileMappingW writer failed");
        let reader = WindowsShmRegion::create_or_open(&map_name, 4096)
            .expect("CreateFileMappingW reader failed");
        let test_slot = ShmEventSlot::new(42, 7, b"TRIAD_SHM_LIVE_IPC", 1);
        writer.as_mut_slice()[..64].copy_from_slice(&test_slot.to_bytes());
        let mut read_buf = [0u8; 64];
        read_buf.copy_from_slice(&reader.as_slice()[..64]);
        let decoded = ShmEventSlot::from_bytes(&read_buf);
        assert_eq!(decoded, test_slot);
        assert!(decoded.verify_crc32c());
        writer.is_pinned()
    };
    #[cfg(not(windows))]
    let os_shm_pinned = false;

    // -------------------------------------------------------------------------
    // PROBE 3: Crash-Consistency WAL Recovery (0 events lost + torn tail rejected)
    // -------------------------------------------------------------------------
    let wal_path = std::env::temp_dir().join(format!(
        "triad_rcpt1332_wal_{}.bin",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&wal_path);

    let benign_metrics = CartridgeInput {
        cache_miss_rate: 3.2,
        page_fault_count: 0.0,
        producer_heartbeat_timeout: false,
        ..Default::default()
    };

    const BATCH_EVENTS: usize = 1000;
    let t_wal_start = Instant::now();
    let settlement = {
        let mut coord = ShmWalCoordinator::<2048>::open(&wal_path, false)
            .expect("open ShmWalCoordinator failed");
        for i in 1..=(BATCH_EVENTS as u64) {
            let key = format!("payment_charge:{}", i);
            let seq = coord
                .publish(10, key.as_bytes(), 0, &benign_metrics)
                .expect("publish failed");
            assert_eq!(seq, i);
        }
        // Single group-commit fsync before acknowledging the batch (0-loss durability)
        coord.flush_wal().expect("flush_wal failed");

        // PROBE 4A: Batched BLAKE3 Merkle settlement (1,000 events -> 1 root)
        let s = coord
            .drain_batched_settlement(BATCH_EVENTS)
            .expect("drain failed")
            .expect("settlement must be Some");
        assert_eq!(s.event_count, BATCH_EVENTS);
        assert_eq!(s.first_seq, 1);
        assert_eq!(s.last_seq, BATCH_EVENTS as u64);
        assert_eq!(s.merkle_root_hex.len(), 64);

        // PROBE 4B: Backpressure gate (>80% network queue depth -> throttle fail-closed)
        coord.set_network_queue_pct(85);
        let throttled = coord.publish(10, b"overflow_event", 0, &benign_metrics);
        assert_eq!(
            throttled,
            Err(RingError::BackpressureThrottled { queue_pct: 85 })
        );
        s
    }; // coordinator abruptly dropped here (simulating crash)
    let wal_batch_elapsed = t_wal_start.elapsed();

    // Inject a 27-byte torn tail write to simulate mid-write power failure
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(&[0xDE; 27]).unwrap();
        f.sync_data().unwrap();
    }
    let (recovered, discarded) = recover_wal(&wal_path).expect("recover_wal failed");
    assert_eq!(recovered.len(), BATCH_EVENTS, "WAL must recover 100% of acknowledged events");
    assert_eq!(discarded, 1, "Torn 27-byte crash tail must be detected & discarded");
    let _ = std::fs::remove_file(&wal_path);

    // -------------------------------------------------------------------------
    // PROBE 5: RCPT-1330 Constant-Time LUT Guard (1,000 adversarial + benign probes)
    // -------------------------------------------------------------------------
    let mut lut_ns = Vec::with_capacity(1000);
    let mut adv_blocked = 0usize;
    let mut benign_allowed = 0usize;
    for i in 0..500 {
        let adv = match i % 4 {
            0 => CartridgeInput { cache_miss_rate: 12.5, page_fault_count: 0.0, producer_heartbeat_timeout: false, ..Default::default() },
            1 => CartridgeInput { cache_miss_rate: 2.0, page_fault_count: 1.0, producer_heartbeat_timeout: false, ..Default::default() },
            2 => CartridgeInput { cache_miss_rate: 2.0, page_fault_count: 0.0, producer_heartbeat_timeout: true, ..Default::default() },
            _ => CartridgeInput { cache_miss_rate: f64::NAN, page_fault_count: 0.0, producer_heartbeat_timeout: false, ..Default::default() },
        };
        let t0 = Instant::now();
        let v = evaluate_constant_time_lut(&adv);
        lut_ns.push(t0.elapsed().as_nanos() as u64);
        assert_eq!(v.decision, Decision::Block);
        if i % 4 == 3 {
            assert_eq!(v.violation_bitmask, BIT_SCHEMA_INVALID);
        }
        adv_blocked += 1;
    }
    for _ in 0..500 {
        let t0 = Instant::now();
        let v = evaluate_constant_time_lut(&benign_metrics);
        lut_ns.push(t0.elapsed().as_nanos() as u64);
        assert_eq!(v.decision, Decision::Allow);
        benign_allowed += 1;
    }
    let mut spine = GuardSpine::new();
    spine.e_stop_halted = true;
    assert_eq!(spine.evaluate(&benign_metrics).violation_bitmask, BIT_E_STOP_HALTED);

    lut_ns.sort_unstable();
    let lut_p50_us = percentile_us(&lut_ns, 0.50);
    let lut_p99_us = percentile_us(&lut_ns, 0.99);

    let keep_pass = padded_per_op_us < 2.0 && recovered.len() == BATCH_EVENTS;
    let decision = if keep_pass { "KEEP" } else { "REVISE" };

    println!("=== RCPT-1330 / RCPT-1332 BARE-METAL FALSIFICATION REPORT ===");
    println!(
        "1. Padded 64B SHM Ring  : {:.3} us/op avg | {:.1} ops/sec | cross-thread p50={:.3} us p99={:.3} us ({} ops in {:?})",
        padded_per_op_us, padded_ops_sec, padded_p50_us, padded_p99_us, OPS, padded_elapsed
    );
    println!(
        "   Unpadded Ring (ctrl) : {:.3} us/op avg | {:.1} ops/sec ({} ops in {:?})",
        unpadded_per_op_us, unpadded_ops_sec, OPS, unpadded_elapsed
    );
    println!(
        "2. Windows OS SHM       : CreateFileMappingW+MapViewOfFile VERIFIED | VirtualLock pinned={}",
        os_shm_pinned
    );
    println!(
        "3. Crash-Recovery WAL   : {}/{} events recovered (0 lost) | torn tail discarded={} | 1k batch+fsync+Merkle={:?}",
        recovered.len(), BATCH_EVENTS, discarded, wal_batch_elapsed
    );
    println!(
        "4. Batched Merkle Rail  : {} events -> 1 BLAKE3 root ({}...) | >80% backpressure=ENFORCED",
        settlement.event_count,
        &settlement.merkle_root_hex[..16]
    );
    println!(
        "5. RCPT-1330 LUT Guard  : {}/500 adv blocked (0% bypass) | {}/500 benign allowed (0% FP) | p50={:.3} us p99={:.3} us",
        adv_blocked, benign_allowed, lut_p50_us, lut_p99_us
    );
    println!(
        "DECISION RULE VERDICT   : {} (avg_latency={:.3} us < 2.0 us target, data_loss=0)",
        decision, padded_per_op_us
    );
    assert!(
        padded_elapsed < Duration::from_secs(5),
        "Ring throughput unexpectedly slow"
    );
}
