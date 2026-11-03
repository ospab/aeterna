// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Cryptographic and tunnel throughput benchmark for OSTP.

use liboos::println;
use ostp_core::crypto::{derive_all_secrets, NoiseRole, NoiseSession, SessionCipher};

pub fn run() {
    println!("[ostp-bench] Running OSTP cryptographic performance benchmarks...");

    // 1. Key Derivation & Secrets Benchmark
    let key = b"0123456789abcdef0123456789abcdef";
    let t0 = liboos::uptime_ticks();
    let iters = 1000;
    for _ in 0..iters {
        let _ = derive_all_secrets(key);
    }
    let t1 = liboos::uptime_ticks();
    let dt_ms = (t1.saturating_sub(t0)).max(1) * 10;
    let kps = (iters as u64 * 1000) / dt_ms;
    println!("  Key derivation (BLAKE2s + HKDF) : {} derivations/sec ({} ms)", kps, dt_ms);

    // 2. Noise Handshake State Machine Benchmark
    let secrets = derive_all_secrets(key);
    let t0 = liboos::uptime_ticks();
    let noise_iters = 500;
    for _ in 0..noise_iters {
        if let Ok(mut initiator) = NoiseSession::new(NoiseRole::Initiator, &secrets.psk) {
            let mut out = [0u8; 128];
            let _ = initiator.write_handshake(&[], &mut out);
        }
    }
    let t1 = liboos::uptime_ticks();
    let dt_ms = (t1.saturating_sub(t0)).max(1) * 10;
    let hs_per_sec = (noise_iters as u64 * 1000) / dt_ms;
    println!("  Noise IKpsk2 Handshakes        : {} handshakes/sec ({} ms)", hs_per_sec, dt_ms);

    // 3. Symmetric Cipher Throughput (ChaCha20-Poly1305 AEAD)
    let cipher = SessionCipher::new(&secrets.psk);
    let payload = [0x5Au8; 1400]; // Standard MTU frame

    let t0 = liboos::uptime_ticks();
    let frame_iters = 2000;
    for i in 0..frame_iters {
        if let Ok(ct) = cipher.encrypt(i as u64, &payload, &[]) {
            let _ = cipher.decrypt(i as u64, &ct, &[]);
        }
    }
    let t1 = liboos::uptime_ticks();
    let dt_ms = (t1.saturating_sub(t0)).max(1) * 10;
    let total_bytes = frame_iters as u64 * 1400 * 2; // encrypt + decrypt
    let mb_per_sec = (total_bytes * 1000) / (dt_ms * 1024 * 1024);
    println!("  ChaCha20-Poly1305 AEAD         : {} MiB/s ({} frames in {} ms)", mb_per_sec, frame_iters * 2, dt_ms);

    println!("[ostp-bench] All benchmarks completed successfully.");
}
