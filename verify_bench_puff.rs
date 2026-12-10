//! Verification-only benchmark written for the AIBTC/Pathways "tradeoffs" bounty.
//!
//! Times `verify()` for:
//!   * the smallest stateful signature (UXMSS depth 8, counter 0, 548 B),
//!   * the largest stateful signature (UXMSS depth 255, deepest leaf, 4,619 B),
//!   * the stateless fallback (5,777 B),
//! and reports wall-clock microseconds, TSC cycles, and per-signature-byte cost.
//! Also measures raw SHA-256 throughput on the same machine so the per-byte
//! numbers can be compared with the hash rate they are bounded by.
//!
//! Build: cargo run --release --example verify_bench_puff

use sha2::{Digest, Sha256};
use shrincs::{keygen, params::*, sign, verify, Structure};
use std::hint::black_box;
use std::time::Instant;

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn tsc() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}
#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
fn tsc() -> u64 {
    0
}

fn stats(mut v: Vec<f64>) -> (f64, f64, f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = v.len();
    let mean = v.iter().sum::<f64>() / n as f64;
    let med = v[n / 2];
    let p01 = v[(n as f64 * 0.01) as usize];
    let p99 = v[((n as f64 * 0.99) as usize).min(n - 1)];
    (mean, med, p01, p99, v[0])
}

fn bench(label: &str, iters: usize, sig_len: usize, mut f: impl FnMut() -> bool) {
    for _ in 0..(iters / 10).max(50) {
        black_box(f());
    }
    let mut t = Vec::with_capacity(iters);
    let mut c = Vec::with_capacity(iters);
    let mut ok = 0usize;
    let mut batch = 50;
    if sig_len > 4000 {
        batch = 10;
    }
    let loops = (iters / batch).max(1);
    for _ in 0..loops {
        let t0 = Instant::now();
        let c0 = tsc();
        let mut good = 0usize;
        for _ in 0..batch {
            good += f() as usize;
        }
        let c1 = tsc();
        let el = t0.elapsed().as_secs_f64() / batch as f64;
        ok += good;
        t.push(el);
        c.push((c1 - c0) as f64 / batch as f64);
    }
    let (mean, med, p01, p99, min) = stats(t);
    let (cmean, ..) = stats(c);
    println!(
        "{:<46} sig_B={:<5} ok={:<6} mean_us={:<10.3} med_us={:<10.3} p01_us={:<10.3} p99_us={:<10.3} min_us={:<10.3} cycles={:<9.0} us_per_B={:.5} ns_per_B={:.3}",
        label,
        sig_len,
        ok,
        mean * 1e6,
        med * 1e6,
        p01 * 1e6,
        p99 * 1e6,
        min * 1e6,
        cmean,
        med * 1e6 / sig_len as f64,
        med * 1e9 / sig_len as f64
    );
}

fn main() {
    println!("shrincs-rs version {}", env!("CARGO_PKG_VERSION"));
    println!("params: N={} SF_MIN={} SF_MAX={} SL={} PUBKEY={}", N, SF_SIGNATURE_SIZE_MIN, SF_SIGNATURE_SIZE_MAX, SL_SIGNATURE_SIZE, PUBKEY_SIZE);
    shrincs::verify_parameter_consistency().expect("parameter consistency");

    let seed = [7u8; SEED_SIZE];
    let msg = [0x5au8; 32];

    // ---- stateful, smallest signature (first leaf of an unbalanced tree) ----
    {
        let structure = Structure::unbalanced(8);
        let (sk, pk) = keygen(&seed, structure).expect("keygen");
        let sig = sign(&msg, b"", &sk, Some(0), None).expect("sign");
        println!("stateful-small sig len = {}", sig.len());
        assert!(verify(&msg, &sig, b"", &pk));
        bench("stateful UXMSS d=8, leaf 0 (smallest)", 20000, sig.len(), || {
            verify(&msg, black_box(&sig), b"", &pk)
        });
        // negative control: flip a byte, verification must fail
        let mut bad = sig.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(!verify(&msg, &bad, b"", &pk), "corrupted signature must fail");
        println!("negative control: corrupted stateful signature rejected");
    }

    // ---- stateful, largest signature (deepest leaf of an unbalanced tree) ----
    {
        let structure = Structure::unbalanced(255);
        let (sk, pk) = keygen(&seed, structure).expect("keygen");
        let sig = sign(&msg, b"", &sk, Some(255), None).expect("sign");
        println!("stateful-max sig len = {}", sig.len());
        assert!(verify(&msg, &sig, b"", &pk));
        bench("stateful UXMSS d=255, deepest leaf (largest)", 20000, sig.len(), || {
            verify(&msg, black_box(&sig), b"", &pk)
        });
    }

    // ---- stateless fallback ----
    {
        let structure = Structure::balanced(5).unwrap();
        let (sk, pk) = keygen(&seed, structure).expect("keygen");
        let sig = sign(&msg, b"", &sk, None, None).expect("sign");
        println!("stateless sig len = {}", sig.len());
        assert!(verify(&msg, &sig, b"", &pk));
        bench("stateless SLH-DSA fallback", 4000, sig.len(), || {
            verify(&msg, black_box(&sig), b"", &pk)
        });
        let mut bad = sig.clone();
        bad[0] ^= 1;
        assert!(!verify(&msg, &bad, b"", &pk), "corrupted signature must fail");
        println!("negative control: corrupted stateless signature rejected");
    }

    // ---- raw SHA-256 throughput (the floor every hash-based verifier pays) ----
    {
        let mut buf = vec![0u8; 1 << 20];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = i as u8;
        }
        let n = 200;
        let t0 = Instant::now();
        let c0 = tsc();
        for _ in 0..n {
            let mut h = Sha256::new();
            h.update(black_box(&buf));
            black_box(h.finalize());
        }
        let el = t0.elapsed().as_secs_f64();
        let cy = (tsc() - c0) as f64;
        let mib = (n * buf.len()) as f64 / (1024.0 * 1024.0);
        println!(
            "sha256 throughput: {:.1} MiB/s, {:.3} cycles/byte, {:.3} cpb, {} MiB hashed",
            mib / el,
            cy / (n * buf.len()) as f64,
            cy / (n * buf.len()) as f64,
            n
        );
    }
}
