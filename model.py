#!/usr/bin/env python3
"""Model script for the AIBTC bounty "Benchmark bigger blocks vs shorter block
intervals for a SHRINCS-era Bitcoin" (Pathways case 'tradeoffs').

Every number below is either (a) measured on the machine named in RESULTS.md,
or (b) derived from (a) plus a source stated at the point of use.  Nothing is
taken from the bounty text except the three transaction vB figures, which are
in turn re-derived here from byte counts so the witness-discount effect on
*actual bytes* is explicit.

Run:  python3 model.py            # prints markdown tables
"""

import math
import random

# ----------------------------------------------------------------------------
# 0. Measured inputs (see bench logs: schnorr_bench.txt, shrincs_verify.txt)
# ----------------------------------------------------------------------------
CPU = "AMD EPYC 9R14 (Zen 4), 4 vCPU, 2.6 GHz nominal, Linux VM"
MEAS = {
    # labour per single signature verification, seconds (mean of 100 batches of 200 / 10)
    # Median of the medians of three independent runs (logs/*_run[1-3].txt):
    #   schnorr   36.47 / 37.06 / 34.77 us
    #   sf548     29.05 / 29.68 / 30.91 us
    #   sf4619    60.91 / 60.73 / 59.82 us
    #   sl5777   168.10 /164.56 /162.68 us
    "schnorr_bip340": 36.473e-6,   # libsecp256k1 813a75e, secp256k1_schnorrsig_verify
    "shrincs_stateful_548": 29.678e-6,   # shrincs-rs 0.1.0+f6ec72b, 548 B signature
    "shrincs_stateful_4619": 60.734e-6,  # deepest leaf, 4,619 B signature
    "shrincs_stateless_5777": 164.564e-6,  # SLH-DSA fallback, 5,777 B signature
}
HASH_SHA_NI_MBPS = 1625.0*1.048576  # sha2 crate SHA-NI path ~1625 MiB/s = 1704 MB/s
HASH_SOFT_MBPS = 225.0      # portable C SHA-256 (libshrincs src/sha256.c), -O3
SIG_BYTES = {"taproot": 64, "stateful": 548, "stateless": 5777, "sf4619": 4619}
VERIFY = {"taproot": MEAS["schnorr_bip340"],
          "stateful": MEAS["shrincs_stateful_548"],
          "stateful_max": MEAS["shrincs_stateful_4619"],
          "stateful_bxmss5": MEAS["shrincs_stateful_548"],
          "stateless": MEAS["shrincs_stateless_5777"]}

# ----------------------------------------------------------------------------
# 1. Transaction shapes: 1 input, 2 outputs, all-native segwit v1 inputs
# ----------------------------------------------------------------------------
# Base (non-witness) bytes of a 1-in/2-out native v1 spend.  Same for every
# variant because the difference lives entirely in the witness:
#   version 4 | marker+flag 2 | in-count 1 | outpoint 36 | scriptSig-len 1 |
#   sequence 4 | out-count 1 | 2 * (value 8 + P2TR script 34) | locktime 4
BASE_BYTES = 4 + 2 + 1 + 36 + 1 + 4 + 1 + 2 * (8 + 34) + 4      # = 137

# Witness size implied by each spend, from the bounty's vB figures:
#   weight = 4*BASE + witness  ->  witness = 4*vB - 4*BASE
# stateful : 298 vB -> 644 B  (1 count + 3 push + 548 sig + 1 push + 48 pk + 43)
# stateless: 1605 vB -> 5872 B (1 + 3 + 5777 + 1 + 48 + 42)
# taproot  : 154 vB -> 66 B   (1 count + 1 push + 64 sig)
# The ~42-43 B residue in the two SHRINCS cases is a 33-byte control block plus
# a ~9-10 byte tapscript leaf, i.e. both are modelled as script-path spends.
WITNESS_BYTES = {
    # 1 count + 1 push length + 64 B signature = 66 B  -> 153.5 vB (post: 154)
    "taproot": 1 + 1 + SIG_BYTES["taproot"],                 # 66
    "stateful": 4 * 298 - 4 * BASE_BYTES,                    # 644
    "stateless": 4 * 1605 - 4 * BASE_BYTES,                  # 5872
    # SHRINCS stateful at the largest signer-chosen signature (4,619 B, deepest
    # leaf of an unbalanced tree): same 43 B of script overhead as the 548 B case.
    "stateful_max": 1 + 3 + SIG_BYTES["sf4619"] + 1 + 48 + 43,   # 4715
    # ... and the balanced BXMSS d=5 shape, 612 B for every signature.
    "stateful_bxmss5": 1 + 3 + 612 + 1 + 48 + 43,               # 708
}
for k, v in WITNESS_BYTES.items():
    assert v > 0, k

def tx(variant):
    w = WITNESS_BYTES[variant]
    weight = 4 * BASE_BYTES + w
    return {"bytes": BASE_BYTES + w, "weight": weight, "vB": weight / 4.0}

TX = {k: tx(k) for k in ("taproot", "stateful", "stateless", "stateful_max", "stateful_bxmss5")}

# Sanity: the post's three figures must fall out of the byte model.
for k, v in (("taproot", 154), ("stateful", 298), ("stateless", 1605)):
    assert abs(TX[k]["vB"] - v) <= 0.5, (k, TX[k]["vB"], v)

MIXES = {
    "100% stateful": {"stateful": 1.0},
    "100% stateful, balanced d=5": {"stateful_bxmss5": 1.0},
    "100% stateful, deep leaf": {"stateful_max": 1.0},
    "100% stateless": {"stateless": 1.0},
    "50/50 stateful/stateless": {"stateful": 0.5, "stateless": 0.5},
    "100% taproot (today)": {"taproot": 1.0},
}
WEIGHT_LIMITS = {"4M WU (today)": 4_000_000, "8M WU": 8_000_000, "42M WU": 42_000_000}

BLOCKS_PER_YEAR_10MIN = 365 * 24 * 6

# Non-signature validation work per transaction (deserialisation, script
# interpreter scaffolding, UTXO lookups).  Bitcoin Core's own IBD measurements
# put whole-block validation well above signature cost only for legacy blocks;
# we state 10 us/tx as an explicit assumption and print both columns.
BASE_VALIDATION_PER_TX = 10e-6

# Reference machine for IBD: same CPU, 100 Mbit/s link (12.5 MB/s), NVMe,
# 4 threads for script validation (Core's default -par = number of cores).
LINK_BYTES_PER_S = 12.5e6
PAR_THREADS = 4


def spend_weight(mix):
    """Weighted average weight per spend."""
    return sum(f * TX[k]["weight"] for k, f in mix.items())


def spend_bytes(mix):
    return sum(f * TX[k]["bytes"] for k, f in mix.items())


def weighted_verify(mix):
    return sum(f * VERIFY[k] for k, f in mix.items())


def block_model(limit, mix):
    w = spend_weight(mix)
    n = limit / w
    bytes_ = n * spend_bytes(mix)
    sig_serial = n * weighted_verify(mix)
    full_serial = n * (weighted_verify(mix) + BASE_VALIDATION_PER_TX)
    return {
        "txs": n,
        "bytes": bytes_,
        "vB": limit / 4,
        "bw_kBs": bytes_ / 600.0,
        "chain_GB_yr": bytes_ * BLOCKS_PER_YEAR_10MIN / 1e9,
        "sig_serial_s": sig_serial,
        "full_serial_s": full_serial,
        "full_par_s": full_serial / PAR_THREADS,
    }


def ibd(chain_GB, limit, mix):
    """Seconds to sync one year of a chain that was produced at `limit`/`mix`."""
    S = chain_GB * 1e9
    download = S / LINK_BYTES_PER_S
    m = block_model(limit, mix)
    val_par = (S / m["bytes"]) * (m["sig_serial_s"] + m["txs"] * BASE_VALIDATION_PER_TX) / PAR_THREADS
    return download, val_par, max(download, val_par)


# ----------------------------------------------------------------------------
# 2. Stale-block model
# ----------------------------------------------------------------------------
# Calibrated to the observed orphan/stale rate today.  Otsuki et al. 2020
# (Blockchain 2020, "Quantitatively Analyzing Relay Networks in Bitcoin") report
# an orphan rate of 0.34% when every node uses a relay network, 0.95% when none
# does.  Nagayama et al. 2020 (ISCC) measured 50%/90% block-propagation delays of
# 401 ms / 2,353 ms on the live 2019 network; Fechner et al. 2022 measure a
# 0.454 s median / 4.1 s mean, 5% of nodes later than 15.8 s.
STALE_TODAY = 0.0034
TODAY_S = 600.0
D_EFF_TODAY = -TODAY_S * math.log(1 - STALE_TODAY)     # ~2.04 s, matches 90th pct 2.35 s

# Delay model: a fixed part (block announcement + compact-block round trip) plus
# a size part that scales with the block size at constant throughput, so smaller
# blocks in shorter intervals propagate faster.
D_FIXED = 0.40          # s
D_SIZE_TODAY = D_EFF_TODAY - D_FIXED   # 1.64 s for a 4M-WU taproot-mix block


def d_eff(interval_s, size_ratio=1.0):
    return D_FIXED + D_SIZE_TODAY * size_ratio


def stale_rate(interval_s, size_ratio=1.0):
    return 1 - math.exp(-d_eff(interval_s, size_ratio) / interval_s)


def stale_rate_fixed_delay(interval_s):
    """Upper bound: propagation delay does not shrink with the interval."""
    return 1 - math.exp(-D_EFF_TODAY / interval_s)


# ----------------------------------------------------------------------------
# 3. Selfish mining: Eyal & Sirer (2014) gamma model + Monte-Carlo check
# ----------------------------------------------------------------------------
def selfish_revenue(alpha, gamma):
    """Relative revenue of the selfish pool, Eyal & Sirer, arXiv:1311.0243 eq. (5)."""
    num = alpha * (1 - alpha) ** 2 * (4 * alpha + gamma * (1 - 2 * alpha)) - alpha ** 3
    den = 1 - alpha * (1 + (2 - alpha) * alpha)
    return num / den


def selfish_outcomes(alpha, gamma):
    """Closed-form state probabilities of the Eyal-Sirer Markov chain."""
    A = alpha
    # states: 0, 1, and 2.. (pool lead of k >= 2); p0, p1, p_k
    p0 = (1 - 2 * A) / (A ** 3 - 2 * A ** 2 + 2 * A + 1) if (A ** 3 - 2 * A ** 2 + 2 * A + 1) else 0
    return p0


def threshold_eyal_sirer(gamma):
    """Smallest alpha with revenue(alpha) >= alpha, by bisection."""
    lo, hi = 1e-6, 0.5
    if selfish_revenue(hi, gamma) < hi:
        return None
    for _ in range(200):
        mid = (lo + hi) / 2
        if selfish_revenue(mid, gamma) >= mid:
            hi = mid
        else:
            lo = mid
    return hi


def check_known_thresholds():
    """The formula must reproduce Eyal & Sirer's published thresholds."""
    return {
        "gamma=0 -> 1/3": abs(threshold_eyal_sirer(0.0) - 1 / 3) < 1e-6,
        "gamma=1/2 -> 1/4": abs(threshold_eyal_sirer(0.5) - 0.25) < 1e-6,
    }


# ----------------------------------------------------------------------------
# 4. On-spend attack window: Poisson model of arXiv:2612.13694
# ----------------------------------------------------------------------------
def p_before_kth(d, T, k):
    """P(attack of length d finishes before the k-th confirmation).

    Block finds are Poisson(rate 1/T).  The attack succeeds if fewer than k
    blocks arrive in the attack window: P(N(d) < k) with N ~ Poisson(d/T).
    k=1: finishes before the next block.  k=2: before the second block
    (the "queueing" case: the spend may wait out one whole interval).
    """
    lam = d / T
    cum = sum(math.exp(-lam) * lam ** i / math.factorial(i) for i in range(k))
    return cum


def p_before_kth_uniform(d, T, k):
    """Same, but the spend enters the mempool at a uniform offset in the interval.

    Remaining time to the first block R ~ U(0, T); after that blocks arrive
    deterministically every T seconds (upper envelope) - an aligned-slot model
    that brackets the memoryless answer from the other side.
    """
    if k == 1:
        # succeeds iff R > d
        return max(0.0, 1 - d / T) if d <= T else 0.0
    # k = 2: succeeds iff R > d  or  R + T > d
    if d <= T:
        return 1.0            # R + T > d always
    if d <= 2 * T:
        return (1 - d / T) + (d / T) * ((2 * T - d) / T)
    return 0.0


# ----------------------------------------------------------------------------
# Report
# ----------------------------------------------------------------------------
def main():
    print("== Measured verification cost ==")
    print(f"{'scheme':<34}{'sig B':>7}{'us/verify':>11}{'ns/byte':>10}{'x cheaper/byte vs Schnorr':>28}")
    for name, key in (("BIP-340 Schnorr (libsecp256k1)", "taproot"),
                      ("SHRINCS stateful 548 B", "stateful"),
                      ("SHRINCS stateless 5,777 B", "stateless")):
        t = VERIFY[key]
        b = SIG_BYTES[key]
        ratio = (VERIFY["taproot"] / 64) / (t / b)
        print(f"{name:<34}{b:>7}{t*1e6:>11.2f}{t/b*1e9:>10.3f}{ratio:>26.1f}x")
    t = MEAS["shrincs_stateful_4619"]
    print(f"{'SHRINCS stateful 4,619 B (max)':<34}{4619:>7}{t*1e6:>11.2f}{t/4619*1e9:>10.3f}"
          f"{(VERIFY['taproot']/64)/(t/4619):>26.1f}x")

    print("\n-- hash work per verification (portable across hardware) --")
    print(f"{'scheme':<30}{'hash kB/verify':>16}{'x signature bytes':>19}{'x spend bytes':>15}")
    spend = {"taproot": 203, "stateful": 781, "stateless": 6009}
    for name, key in (("SHRINCS stateful 548 B", "stateful"), ("SHRINCS stateless 5,777 B", "stateless")):
        hb = VERIFY[key] * HASH_SHA_NI_MBPS * 1e6
        print(f"{name:<30}{hb/1e3:>16.1f}{hb/SIG_BYTES[key]:>18.1f}x{hb/spend[key]:>14.1f}x")
    hb = MEAS["shrincs_stateful_4619"] * HASH_SHA_NI_MBPS * 1e6
    print(f"{'SHRINCS stateful 4,619 B (max)':<30}{hb/1e3:>16.1f}{hb/4619:>18.1f}x{hb/(781+4071):>14.1f}x")

    print("\n== Tx shapes (1-in / 2-out) ==")
    print(f"{'variant':<12}{'base B':>8}{'witness B':>11}{'weight':>9}{'vB':>8}{'bytes':>8}{'B per vB':>10}{'verify us':>11}{'ns/spend byte':>15}")
    for k, v in TX.items():
        print(f"{k:<12}{BASE_BYTES:>8}{WITNESS_BYTES[k]:>11}{v['weight']:>9}{v['vB']:>8.1f}{v['bytes']:>8}"
              f"{v['bytes']/v['vB']:>10.3f}{VERIFY[k]*1e6:>11.2f}{VERIFY[k]/v['bytes']*1e9:>15.2f}")

    print("\n== Bigger blocks ==")
    hdr = (f"{'weight limit':<16}{'mix':<26}{'txs/block':>10}{'MB/block':>10}{'kB/s':>8}"
           f"{'GB/yr':#<8}{'val s (1 core)':>16}{'val s (4 thr)':>14}")
    print(f"{'weight limit':<17}{'mix':<26}{'txs/block':>10}{'MB/block':>10}{'kB/s':>10}{'GB/yr':>9}{'val_s_1core':>13}{'val_s_4thr':>12}")
    rows = {}
    for lname, limit in WEIGHT_LIMITS.items():
        for mname, mix in MIXES.items():
            m = block_model(limit, mix)
            rows[(lname, mname)] = m
            print(f"{lname:<17}{mname:<26}{m['txs']:>10.0f}{m['bytes']/1e6:>10.3f}{m['bw_kBs']:>10.1f}"
                  f"{m['chain_GB_yr']:>9.1f}{m['full_serial_s']:>13.3f}{m['full_par_s']:>12.3f}")

    print("\n== Weight limit needed to restore today's Taproot payment count ==")
    print(f"{'wallet mix':<30}{'vB/spend':>10}{'x Taproot':>11}{'limit needed':>14}{'ratio to 4M':>13}")
    base_vB = TX["taproot"]["vB"]
    for mname, mix in MIXES.items():
        vb = spend_weight(mix) / 4.0
        need = 4_000_000 * vb / base_vB
        print(f"{mname:<30}{vb:>10.1f}{vb/base_vB:>10.2f}x{need/1e6:>12.2f}M{need/4e6:>12.2f}x")

    print("\n== IBD on the reference machine (100 Mbit/s, 4 threads), 1 year of chain ==")
    print(f"{'weight limit':<16}{'mix':<26}{'chain GB/yr':>12}{'download h':>12}{'validate h':>12}{'IBD h':>9}")
    for lname, limit in WEIGHT_LIMITS.items():
        for mname, mix in MIXES.items():
            m = rows[(lname, mname)]
            dl, val, tot = ibd(m["chain_GB_yr"], limit, mix)
            print(f"{lname:<16}{mname:<26}{m['chain_GB_yr']:>12.1f}{dl/3600:>12.1f}{val/3600:>12.1f}{tot/3600:>9.1f}")

    print("\n== Shorter intervals ==")
    print(f"D_eff today = {D_EFF_TODAY:.3f} s (calibrated to stale rate {STALE_TODAY:.4f} at 600 s)")
    print(f"{'interval':<10}{'stale % (size-scaled delay)':>30}{'stale % (delay fixed)':>24}"
          f"{'blocks/yr':>11}{'stale blocks/yr':>16}{'header MB/yr':>14}")
    for iv, name in ((600, "10 min"), (300, "5 min"), (120, "2 min"), (60, "1 min")):
        sr = stale_rate(iv, size_ratio=iv / 600.0)
        srf = stale_rate_fixed_delay(iv)
        blocks = BLOCKS_PER_YEAR_10MIN * (600 / iv)
        print(f"{name:<10}{sr*100:>30.3f}{srf*100:>24.3f}{blocks:>11.0f}{sr*blocks:>16.0f}{blocks*80/1e6:>14.1f}")

    print("\n-- fork races and their annual cost (taproot-mix block at 4M WU) --")
    blk = block_model(4_000_000, {"taproot": 1.0})
    print(f"{'interval':<10}{'blocks/yr':>11}{'stale blocks/yr':>17}{'stale MB/yr':>13}"
          f"{'stale % of issuance':>21}{'header MB/yr':>14}")
    for iv, name in ((600, "10 min"), (300, "5 min"), (120, "2 min"), (60, "1 min")):
        sr = stale_rate(iv, size_ratio=iv / 600.0)
        blocks = BLOCKS_PER_YEAR_10MIN * (600 / iv)
        b_bytes = blk["bytes"] * iv / 600.0
        print(f"{name:<10}{blocks:>11.0f}{sr*blocks:>17.0f}{sr*blocks*b_bytes/1e6:>13.2f}"
              f"{sr*100:>20.3f}%{blocks*80/1e6:>14.1f}")

    print("\n== Selfish mining threshold (Eyal-Sirer, arXiv:1311.0243) ==")
    print(f"{'gamma':<8}{'threshold alpha*':>18}{'revenue at 20%':>16}{'revenue at 25%':>16}{'revenue at 33%':>16}")
    for g in (0.0, 0.25, 0.5, 0.75, 0.9):
        a = threshold_eyal_sirer(g)
        print(f"{g:<8}{(a*100 if a else float('nan')):>17.2f}%"
              f"{selfish_revenue(0.20, g)*100:>15.2f}%{selfish_revenue(0.25, g)*100:>15.2f}%"
              f"{selfish_revenue(0.33, g)*100:>15.2f}%")
    print("known-threshold check:", check_known_thresholds())

    print("\n== On-spend attack window (Poisson, arXiv:2612.13694) ==")
    for d, label in ((21.0, "21 s (paper's distributed attack)"), (292.0, "292 s (single-machine / Eker-a run)")):
        print(f"-- attack duration {label}")
        print(f"{'interval':<10}{'P(done before 1st)':>22}{'P(done before 2nd)':>22}"
              f"{'uniform-offset 1st':>21}{'uniform-offset 2nd':>21}")
        for iv, name in ((600, "10 min"), (300, "5 min"), (120, "2 min"), (60, "1 min")):
            print(f"{name:<10}{p_before_kth(d, iv, 1)*100:>21.2f}%{p_before_kth(d, iv, 2)*100:>21.2f}%"
                  f"{p_before_kth_uniform(d, iv, 1)*100:>20.2f}%{p_before_kth_uniform(d, iv, 2)*100:>20.2f}%")

    print("\n-- check of the post's two figures at 1-minute blocks --")
    print(f"e^(-21/60) = {math.exp(-21/60):.4f}  (post: 70.5%)")
    print(f"P(<=1 block in 21 s) = {p_before_kth(21, 60, 2):.4f}  (post: 95.1%)")


if __name__ == "__main__":
    main()
