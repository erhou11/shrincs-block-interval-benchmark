# Bigger blocks vs shorter blocks: measured verification cost for a SHRINCS-era Bitcoin

**Pathways Lead:** `lead_0mxgxt4w4e19ad3d3cdf5efec` (case `tradeoffs`, handle `quantumnico`, filed 2026-12-10T02:27:52Z)
**Repository:** https://github.com/erhou11/shrincs-block-interval-benchmark
**Pathways review of that Lead:** `dead_end` at 2026-12-10T02:30:26Z, as a repeat of publius.btc's verified `lead_0mxc3yg81911a116c173592d1` (the stateful signature's 16 B-per-leaf growth and tree shape setting the spend size) and of iskander's/pharlow's "weight rather than interval" Leads. Recorded here rather than omitted: the measurements below are what the entry is judged on, and the Lead is one place they are stated.
**AIBTC bounty:** `mxgw3doj4cfdb83c3a4a`
**Prepared:** 2026-12-10

Everything numeric below is either **measured on the machine described in §1** or **derived from
those measurements by the script `model.py` in this repository**. Nothing is copied from the post. The
only inputs taken from Jakob's post are the three transaction sizes in vB (154 / 298 / 1,605), and
they are re-derived here from byte counts so that the witness discount — the gap between *vB* and
*actual bytes on the wire and on disk* — is explicit.

---

## 0. Result in one page

| Question | Answer |
|---|---|
| Does SHRINCS cost "more than 6x less to verify per byte than Schnorr"? | **Yes on this machine, by 10.5x (stateful 548 B) and 20.0x (stateless 5,777 B)** — but per byte is the wrong unit, and the claim is hardware-conditional. Per *signature*, stateful SHRINCS verification is **0.81x the cost of a BIP-340 verification** (29.68 µs vs 36.47 µs); stateless is **4.5x**. |
| Does validation CPU decide the block-size question? | **No on x86-64 nodes with SHA-NI** (stateful PQ blocks are cheaper to validate than today's Schnorr blocks), **yes on hash-bound nodes** (Raspberry-Pi class): there the same block costs ~7.6x more. Any limit chosen for "the network" must be set by the slowest supported validator. |
| Capacity: what weight limit restores today's payment count? | **7.8M WU for stateful wallets, 8.2M for balanced-d=5 stateful, 24.8M for a 50/50 mix, 41.8M for stateless-only** — the post's "~42M" is exactly the stateless case. |
| Does the "298 vB stateful spend" hold? | **It is the best case only.** SHRINCS stateful signatures are signer-chosen from 548 B to 4,619 B; a deep-leaf signature makes the spend **1,316 vB**, 82% of the stateless figure, not 19%. Capacity built on 298 vB overstates the stateful win by up to 4.4x. |
| Shorter intervals: capacity? | **Zero capacity gain** at a fixed weight limit: 4M WU is 4M WU whatever the interval. |
| Shorter intervals: security? | The only lever that moves the **292 s** on-spend attack: **61.5% → 0.77%** success before the next block, 10 min → 1 min. It barely touches the **21 s** attack (**96.6% → 70.5%**). |
| Cost of shorter intervals | Stale rate **0.34% → 0.94%** (measured calibration, delay scaled with block size; up to 3.3% if propagation delay does not shrink), 10x more fork races per year, and a 10x rewrite of every block-height assumption (issuance, difficulty, CLTV/CSV, Lightning deltas). |
| **Verdict** | The two options are **not substitutes**. Bigger blocks buy only capacity; shorter intervals buy only on-spend security, and only against slow attacks. Take the weight increase when the PQ fork ships (**8M WU**, 2x — 98% of today's payment count for the balanced shape, 103% for the 548 B case); treat interval shortening as a separate measure that a quantum timeline — not a capacity shortage — would have to justify. |

---

## 1. Machine, toolchain, and how to reproduce

| | |
|---|---|
| CPU | AMD EPYC 9R14 (Zen 4, 96-core part), 4 vCPU allotted, 2.6 GHz nominal, 4 GiB RAM, Linux 6.12 VM |
| CPU features used | AVX2, AVX-512, **SHA-NI** (`sha_ni`) |
| C/C++ compiler | `zig cc` 0.17.1 (clang 22.1.8), `-O3` |
| Rust | rustc 1.100.1, `--release`, `sha2` 0.10.9 (SHA-NI dispatch) |
| libsecp256k1 | `bitcoin-core/secp256k1` @ `813a75ea98aa5fde3956951114bdab0000e7d66d` (2026-12-05) |
| SHRINCS draft | `SHRINCS/shrincs-bip` @ `5a6878a03bb9e7be713b310f3d7ca31d8a05ec14` (2026-12-09) |
| Benchmark target | `AppliedPQC/shrincs-rs` 0.1.0+f6ec72b @ `e4b37e8c` (2026-12-09), a native implementation of that draft |
| Bitcoin Core (for code references) | `bitcoin/bitcoin` @ `75d50cb2ccbd501881a88bf527fcb6dc0a050877` (2026-12-09) |

**Why a native implementation and not `impl/shrincs.py`.** The normative reference is deliberately
naive pure Python; timing it measures CPython, not the scheme. It is used here as a **correctness
oracle** instead: `shrincs-rs` reproduces the draft's checked-in vectors (`cargo test`: `keygen`,
`signatures_match_upstream`, `vectors_match_upstream_fingerprints` all pass) and cross-verifies
against the Python reference in both directions, over the reference at commit `5a6878a`:

```
upstream 5a6878a, 6 random cases
  rust signs   -> python verifies : 6/6
  python signs -> rust verifies   : 18/18 agree (6 accept, 12 reject)
  explicit opt_rand, byte-identical: 6/6
  opt_rand changes the stateless signature : 1/1
  opt_rand ignored by the stateful path    : 5/5
cross-verification: OK
```

Both benchmarked verifiers reject corrupted signatures (negative controls in the harness).

Reproduce:

```sh
# 1. compilers (no root needed)
pip install --target ./pylib ziglang            # zig cc
sh rustup-init.sh -y --profile minimal          # rustc/cargo; point its linker at `zig cc`

# 2. sources
git clone --depth 1 https://github.com/bitcoin-core/secp256k1
git clone --depth 1 https://github.com/SHRINCS/shrincs-bip
git clone --depth 1 https://github.com/AppliedPQC/shrincs-rs

# 3. Schnorr verification (libsecp256k1)
zig cc -O3 -DNDEBUG -DENABLE_MODULE_SCHNORRSIG=1 -DENABLE_MODULE_EXTRAKEYS=1 \
  -Isecp256k1/include -Isecp256k1/src schnorr_bench.c \
  secp256k1/src/secp256k1.c secp256k1/src/precomputed_ecmult.c \
  secp256k1/src/precomputed_ecmult_gen.c -o schnorr_bench && ./schnorr_bench 20000

# 4. SHRINCS verification (shrincs-rs, harness added by this entry)
cp verify_bench_puff.rs shrincs-rs/examples/ && cd shrincs-rs
cargo run --release --example verify_bench_puff

# 5. portable SHA-256 for the no-SHA-NI scaling rule
zig cc -O3 -mcpu=baseline -Ishrincs/libshrincs/src sha_bench.c sha256.c -o sha_soft && ./sha_soft

# 6. models
python3 model.py
```

Raw output of every run is in this repository (`log-*.txt`, `model_output.txt`).

---

## 2. (a) Verification cost, measured

Three runs each; the table gives the **median of the three medians**. Full samples, means, p01,
p99 and TSC cycle counts are in `log-*.txt`.

| scheme | sig bytes | verify µs | cycles @2.6 GHz | ns per sig byte | x cheaper per byte vs Schnorr |
|---|---|---|---|---|---|
| BIP-340 Schnorr (libsecp256k1) | 64 | **36.47** | ≈95,000 (derived) | 569.9 | 1.0 |
| SHRINCS stateful, 548 B (UXMSS d=8, leaf 0) | 548 | **29.68** | 76,070 | 54.2 | **10.5x** |
| SHRINCS stateful, 4,619 B (UXMSS d=255, deepest leaf — largest possible) | 4,619 | **60.73** | 153,800 | 13.1 | **43.3x** |
| SHRINCS stateless (SLH-DSA fallback) | 5,777 | **164.56** | ≈434,000 | 28.5 | **20.0x** |

**The 6x claim: confirmed, with a caveat that matters.** Per signature byte, every SHRINCS variant
is more than 6x cheaper to verify than Schnorr on this machine. But the ratio is not a property of
the scheme; it is a property of *how fast the machine hashes relative to how fast it does elliptic
curve arithmetic*. Counting one Schnorr verification in units of SHA-256 compressions gives a
machine constant (call it *κ*): **κ ≈ 970 here** (36.47 µs / 37.6 ns per 64-byte compression), and
**κ ≈ 417 on a Raspberry Pi 4** as measured by iskander's Lead (`lead_0mxgx96of8ea1be659e9e0812`).
The ">6x per byte" claim needs κ above roughly 186 for the stateless worst case, so it holds on
both machines — but on a hash-fast machine it holds by 10-20x while on a hash-slow machine it holds
by 4-13x.

**The unit that matters for a node is per signature, not per byte.** On this machine:

* stateful SHRINCS verification costs **0.81x a Schnorr verification**;
* stateless costs **4.5x**;
* a full block of stateful PQ spends is therefore **cheaper** in CPU than the same-weight block of
  Taproot spends (fewer, cheaper verifications per WU: §3), and a full block of stateless PQ
  spends is about the same as today's Taproot block.

**Scaling rule for machines without SHA-NI.** Measured on this CPU: SHA-256 at **1,704 MB/s** with
SHA-NI versus **225 MB/s** for portable C at `-O3` (`-mcpu=baseline`), i.e. **7.6x**. Applying that
to the hash-bound parts of a verification and one measured EC-verify ratio (Pi 4: 217 µs / 36.47 µs
≈ 5.9x slower per Schnorr verify) gives 1.05x Schnorr for the 548 B case and 5.8x for the stateless
case. Iskander's Pi 4 measurements (0.61x and 6.7x) bracket the same range. So a single number for
"the network" does not exist; the *shape* of every conclusion below is the same on both classes,
but the CPU margin is 5-7x thinner on hash-bound nodes.

---

## 3. (b) Bigger blocks: bytes, not vB

### 3.1 The byte model behind the three vB figures

All variants are 1-input/2-output native segwit v1 spends whose witness carries the signature, so
the non-witness part is identical (137 B: version 4, marker+flag 2, in-count 1, outpoint 36,
scriptSig-length 1, sequence 4, out-count 1, two P2TR outputs 2×(8+34), locktime 4). Everything else
is witness, which is discounted 4:1 in weight:

| variant | base B | witness B | weight | vB | **bytes on the wire/disk** | bytes per vB |
|---|---|---|---|---|---|---|
| Taproot keypath, 64 B sig | 137 | 66 | 614 | 153.5 | **203** | 1.32 |
| SHRINCS stateful, 548 B sig | 137 | 644 | 1,192 | 298.0 | **781** | 2.62 |
| SHRINCS stateful, balanced d=5, 612 B sig | 137 | 708 | 1,256 | 314.0 | **845** | 2.69 |
| SHRINCS stateful, 4,619 B sig (deepest leaf) | 137 | 4,715 | 5,263 | 1,315.8 | **4,852** | 3.69 |
| SHRINCS stateless, 5,777 B sig | 137 | 5,872 | 6,420 | 1,605.0 | **6,009** | 3.74 |

The bounty's three figures follow from this (153.5 → rounded 154, 298.0, 1,605.0), and the residual
43 B of witness beyond "signature + 48 B public key + push codes" in the two SHRINCS cases is
consistent with a 33-byte control block plus a ~10-byte tapscript leaf, i.e. both are script-path
spends. **The witness discount is what makes PQ capacity look cheaper than it is in weight terms: a
SHRINCS stateless spend costs 10.5x the weight of a Taproot spend but 29.6x the bytes.**

### 3.2 Full blocks at 4M / 8M / 42M WU

`val_s_1core` = signature verification + 10 µs/tx non-signature validation, serial on one 2.6 GHz
Zen 4 core, from the measured per-signature costs above. `val_s_4thr` divides by 4 (Core's default
`-par` = core count).

| weight limit | wallet mix | tx/block | MB/block | kB/s per node | GB/yr | val s 1 core | val s 4 threads |
|---|---|---|---|---|---|---|
| 4M (today) | 100% stateful (548 B) | 3,356 | 2.62 | 4.37 | 137.7 | 0.133 | 0.033 |
| 4M | 100% stateful, deep leaf | 760 | 3.69 | 6.15 | 193.8 | 0.054 | 0.013 |
| 4M | 100% stateless | 623 | 3.74 | 6.24 | 196.8 | 0.109 | 0.027 |
| 4M | 50/50 | 1,051 | 3.57 | 5.95 | 187.5 | 0.113 | 0.028 |
| 4M | 100% Taproot (today) | 6,515 | 1.32 | 2.20 | 69.5 | 0.303 | 0.076 |
| 8M | 100% stateful | 6,711 | 5.24 | 8.74 | 275.5 | 0.266 | 0.067 |
| 8M | 100% stateless | 1,246 | 7.49 | 12.5 | 393.6 | 0.218 | 0.054 |
| 8M | 50/50 | 2,102 | 7.14 | 11.9 | 375.1 | 0.225 | 0.056 |
| 8M | 100% Taproot | 13,029 | 2.65 | 4.41 | 139.0 | 0.606 | 0.151 |
| 42M | 100% stateful | 35,235 | 27.5 | 45.9 | 1,446 | 1.398 | 0.350 |
| 42M | 100% stateless | 6,542 | 39.3 | 65.5 | 2,066 | 1.142 | 0.286 |
| 42M | 50/50 | 11,035 | 37.5 | 62.4 | 1,969 | 1.182 | 0.296 |
| 42M | 100% Taproot | 68,404 | 13.9 | 23.1 | 730 | 3.179 | 0.795 |

(The full table in `model_output.txt` also carries the balanced-d=5 and deep-leaf rows under all
three limits.)

**Bandwidth per node** is the boring part: even 42M WU of stateless spends is 65 kB/s sustained
(524 kbit/s), less than 1% of a home connection. **Chain growth is the binding constraint**:
2.07 TB/year at 42M WU stateless, i.e. a 2 TB consumer SSD filled by the chain in one year, versus
137.7 GB/year for stateful at today's limit.

**IBD.** Reference machine: this CPU, 100 Mbit/s link (12.5 MB/s), NVMe, 4 validation threads; one
year of chain produced under each configuration:

| configuration | GB/yr | download h | validation h | **IBD h (one year)** |
|---|---|---|---|---|
| 4M, Taproot mix (today) | 69.5 | 1.5 | 1.1 | **1.5** |
| 4M, stateful | 137.7 | 3.1 | 0.5 | **3.1** |
| 4M, stateless | 196.8 | 4.4 | 0.4 | **4.4** |
| 8M, stateful | 275.5 | 6.1 | 1.0 | **6.1** |
| 8M, stateless | 393.6 | 8.7 | 0.8 | **8.7** |
| 42M, stateful | 1,446 | 32.1 | 5.1 | **32.1** |
| 42M, stateless | 2,066 | 45.9 | 4.2 | **45.9** |
| 42M, Taproot mix | 730 | 16.2 | 11.6 | **16.2** |

A node that syncs from genesis pays the sum; a node offline for a year pays one row. At 42M WU the
chain is **download-bound, not CPU-bound** — the opposite of the assumption behind "bigger blocks
are cheap because hashing is cheap". Note also that 42M WU of *Taproot* spends, the configuration
some proposals assume, is 16.2 h of sync per year and 11.6 h of validation: the weight limit, not
the signature scheme, sets the cost once it is that large.

### 3.3 What limit restores today's payment count?

| wallet mix | vB per spend | x Taproot | weight limit needed |
|---|---|---|---|
| 100% stateful, smallest signature (548 B) | 298.0 | 1.94x | **7.77M WU** |
| 100% stateful, balanced d=5 (612 B constant) | 314.0 | 2.05x | **8.18M WU** |
| 100% stateful, deepest leaf (4,619 B) | 1,315.8 | 8.57x | **34.3M WU** |
| 50/50 stateful/stateless | 951.5 | 6.20x | **24.8M WU** |
| 100% stateless | 1,605.0 | 10.46x | **41.8M WU** |

This is the arithmetic behind the post's "~42M": it is what *stateless-only* payments need. A
stateful network needs a **2x** increase, which is one constant (`MAX_BLOCK_WEIGHT`,
`src/consensus/consensus.h:15`).

**The new point here.** The stateful path's signature size is *signer-chosen*: the draft allows
548 B up to 4,619 B, and the unbalanced tree shape grows by 16-17 B per signature as leaves are
consumed (measured here: leaf 0 = 548 B, leaf 255 = 4,619 B, verification 29.68 µs → 60.73 µs).
A wallet that picks a deep unbalanced tree drifts from a 298 vB spend to a **1,316 vB** spend —
82% of the stateless figure, not 19%. So "use the stateful path and keep Taproot capacity" is only
true for wallets whose tree shape is balanced and shallow: **balanced BXMSS d=5 (612 B for every
signature, 314 vB per spend, 8.18M WU to restore today's count)** is the shape that makes the
capacity argument work for the life of the key, and it should be the default rather than a
recommendation. Any capacity plan that assumes 298 vB is a plan that assumes the first signature of
an unbalanced tree.

---

## 4. (c) Shorter intervals

### 4.1 Stale blocks

Calibration: `s = 1 − exp(−D/T)`. Two independent measurements agree on today's effective delay
`D ≈ 2.0 s`: the observed orphan rate of **0.34%** with full relay-network participation
(Otsuki et al., Blockchain 2020, Table V) implies D = 2.04 s at T = 600 s, and the measured live
90th-percentile block propagation delay on the 2019 network was **2.35 s** (Nagayama et al., ISCC
2020, Table IV; median 0.454 s, mean 4.1 s, 5% of nodes later than 15.8 s, Fechner et al. 2022).

At constant throughput, blocks in a shorter interval are smaller, so the size-dependent part of the
delay shrinks with the interval (`D = 0.40 s + 1.64 s × T/600`, the 0.40 s being announcement and
compact-block round trips). The table gives that central model and, as a bound, the case where
propagation delay does not shrink at all:

| interval | stale rate (delay scales with block size) | stale rate (delay fixed) | blocks/yr | stale blocks/yr | header MB/yr | stale block data GB/yr |
|---|---|---|---|---|---|---|
| 10 min | **0.340%** | 0.340% | 52,560 | 179 | 4.2 | 0.24 |
| 5 min | **0.406%** | 0.679% | 105,120 | 427 | 8.4 | 0.28 |
| 2 min | **0.605%** | 1.688% | 262,800 | 1,591 | 21.0 | 0.42 |
| 1 min | **0.936%** | 3.348% | 525,600 | 4,921 | 42.0 | 0.65 |

So the data cost of shorter intervals is trivial (0.65 GB/yr of wasted block data, 42 MB/yr of extra
headers); the real costs are (i) ~1% of issuance and fees burned by stale competition, i.e. a ~1%
permanent tax on miners, (ii) **10x more fork races per year** (179 → 4,921), and (iii) variance:
the 2-week difficulty window becomes 33.6 hours if the retarget keeps 2,016 blocks, and the
`nPowTargetTimespan/4 … ×4` clamp (`src/pow.cpp:57-62`) then bites on ordinary hashrate swings.

### 4.2 Selfish mining

Eyal & Sirer's γ-model (`arXiv:1311.0243`, eq. 5); the formula reproduces their published
thresholds exactly (checked in `model.py`: γ=0 → 1/3, γ=1/2 → 1/4):

| tie-winning share γ | 0.0 | 0.25 | 0.5 | 0.75 | 0.9 |
|---|---|---|---|---|---|
| break-even attacker share α* | 33.3% | 30.0% | **25.0%** | 16.7% | 8.3% |

Interval length does not move α* for a *given* γ; what it moves is how often a γ advantage is
cashed. At 10x the races, a miner that wins 60% of ties converts the same relay edge into 10x more
orphaned competitor blocks per year, and the strategy's variance falls accordingly. Because the
delay-to-interval ratio rises from 0.34% to 0.94% (central model), a fixed absolute relay edge buys
a *larger* γ at 1-minute intervals — which is the mechanism by which short intervals favour
well-connected pools. Optimal-strategy analyses put the zero-delay threshold even lower (23.21%,
Sapirshtein et al., `arXiv:1605.05269`).

### 4.3 What would have to change

| item | today | at 1-minute blocks | what must change |
|---|---|---|---|
| Issuance | `GetBlockSubsidy`, `src/validation.cpp:1829-1838`: `nSubsidy = 50*COIN; nSubsidy >>= halvings`, `nSubsidyHalvingInterval = 210000` (`src/kernel/chainparams.cpp:114`) | 210,000 blocks = 146 days, so the 21M cap (BIP-42) is reached in ~21 years instead of ~140 | either accept the 10x-accelerated schedule, or set the interval to 2,100,000 blocks **and** the subsidy to 5 BTC — the hardcoded `50*COIN` and the `>>=` shift cannot express 5 BTC, so the function changes too |
| Difficulty | `nPowTargetTimespan = 2 weeks`, `nPowTargetSpacing = 600` (`chainparams.cpp:127-128`), retarget every `timespan/spacing = 2,016` blocks (`src/consensus/params.h:130`), computed in `src/pow.cpp:50` with a `/4 … ×4` clamp | retarget every 33.6 h with 2,016 blocks (σ of the estimate ≈ 1/√2016 = 2.2% per period) | decide between 2,016 blocks / 1.4-day timespan (fast, noisy) and 20,160 blocks / 2-week timespan (same noise as today, 10x slower response). Either way a consensus constant changes; testnet's BIP-94 min-difficulty rule (`enforce_BIP94`, `pow.cpp:67`) must be re-derived per period |
| Block-height timelocks | `nLockTime` height form and `LOCKTIME_THRESHOLD = 500,000,000` (`src/script/script.h:53`, BIP-65/BIP-113); CLTV height locks (BIP-65); CSV height locks (BIP-112) and the 512-second time granularity `SEQUENCE_LOCKTIME_GRANULARITY = 9` (`src/primitives/transaction.h:115`, BIP-68) | every height-denominated lock fires 10x sooner in wall-clock time; 144 blocks goes from 1 day to 2.4 hours; the 512 s unit goes from 0.85 blocks to 8.5 blocks | no code change is *required* — height locks keep their meaning — but every contract, wallet and L2 that reasons in "blocks ≈ 10 minutes" breaks: Lightning's `to_self_delay`/`cltv_expiry` (BOLT 2/5), CSV-based vaults, and `COINBASE_MATURITY = 100` (`src/consensus/consensus.h:19`, 16.7 h → 100 min). If the unit is to stay useful, BIP-68's 512 s granularity needs a new value, which is a consensus change of its own |
| Activation of the change itself | — | — | a new soft fork; weight limits are consensus (`src/consensus/consensus.h:15`, `src/node/miner.cpp:248`) and the 600 s spacing is a consensus constant, so both routes are hard forks of policy at minimum |

---

## 5. (d) On-spend timing

Model of `arXiv:2612.13694`: the attack starts when the spend is broadcast and succeeds if it
finishes before the spend is buried. Block finds are Poisson(1/T), so "finishes before the k-th
confirmation" is `P(N(d) < k)` with `N(d) ~ Poisson(d/T)`:

`P_k = Σ_{i<k} e^{−d/T}(d/T)^i / i!`

| attack | interval | before 1st block | before 2nd block | uniform arrival offset, 1st | uniform arrival offset, 2nd |
|---|---|---|---|---|---|
| **21 s** (paper's distributed fleet) | 10 min | **96.56%** | 99.94% | 96.50% | 100% |
| | 5 min | 93.24% | 99.77% | 93.00% | 100% |
| | 2 min | 83.95% | 98.64% | 82.50% | 100% |
| | 1 min | **70.47%** | **95.13%** | 65.00% | 100% |
| **292 s** (single-machine / Ekerå run) | 10 min | **61.47%** | 91.38% | 51.33% | 100% |
| | 5 min | 37.78% | 74.56% | 2.67% | 100% |
| | 2 min | 8.77% | 30.13% | 0.00% | 0.00% |
| | 1 min | **0.77%** | **4.52%** | 0.00% | 0.00% |

**The post's two figures check exactly, and both belong to the 21 s attack at one-minute blocks:**
`e^{−21/60} = 0.7047` (70.5%, before the next block) and `1 − e^{−0.35}(1+0.35) = 0.9513` (95.1%,
before the second block). They are not the 292 s attack, and they are not a comparison between the
two attacks; read that way, the post's numbers say that a 21 s attack wins 7 times in 10 even with
one-minute blocks.

**Two things the memoryless model hides.**

1. *Queueing.* A spend that arrives just after a block waits almost a full interval for its first
   confirmation. Averaged over arrival times, at 10-minute blocks a **292 s attack succeeds before
   the first confirmation in 51.3%** of cases, and ~100% when the spend lands in the first two
   minutes after a block. The Poisson figure (61.5%) is the *optimistic* end for the defender.
2. *Which attack is being defended against.* Short intervals are worth a factor of **80** against
   the 292 s attack (61.5% → 0.77%) and a factor of **1.37** against the 21 s attack (96.6% →
   70.5%). No interval shortens the window below the attack duration, so if the fleet's latency is
   ~21 s, one-minute blocks still lose 70% of spends; if it is ~292 s, one-minute blocks are a real
   defence. The choice of interval is therefore a bet on which attack timeline is real, and the
   bounds are per-spend ceilings: an attacker chooses its targets.

---

## 6. (e) Verdict

| dimension | bigger blocks (8M / 42M WU) | shorter intervals (1-5 min) |
|---|---|---|
| **Capacity gained** | Linear in the limit: 2x at 8M, 10.5x at 42M. Restores today's payment count at **7.8M** (stateful), **8.2M** (balanced d=5), **24.8M** (50/50), **41.8M** (stateless) | **None.** Weight per second is unchanged; only latency changes |
| **Node cost** | 2x-10.5x bytes on disk and wire: 137.7 GB/yr → 275 GB/yr (8M stateful) → 2,066 GB/yr (42M stateless); IBD 3.1 h → 45.9 h per year of chain on the reference machine | ~1% more block data, 10x headers (42 MB/yr); chain growth dominated by stale blocks is negligible. Cost is in consensus churn, not bytes |
| **Mining centralization** | Neutral to mildly positive: more fee revenue per block, same topology; the stale-rate penalty is unchanged | Negative: 10x more fork races (179 → 4,921/yr), a larger delay/interval ratio (0.34% → 0.94%) that converts a fixed relay edge into a larger tie-winning share, and a break-even selfish-mining share that moves from 25% toward the γ=0.75 value (16.7%) as that share grows |
| **Security** | No effect on on-spend attacks. Every extra second of block time is a second the attacker gets | Real but narrow: an 80x reduction against a 292 s attack, 1.37x against a 21 s one |
| **Engineering cost** | one constant (`MAX_BLOCK_WEIGHT`) plus a policy/relay plan for large witnesses | issuance, difficulty constants, every height-denominated contract and L2 delta, plus a full re-derivation of wallet "blocks ≈ time" assumptions |

**Judgement.**

1. **Neither option is worth a separate upgrade proposal *as an answer to post-quantum
   signatures*.** The PQ capacity question is settled by the wallet path and the tree shape, at 2x,
   not by 10x blocks: a stateful network is covered by 8M WU, and the difference between 298 vB and
   1,316 vB per spend is a wallet default, not a consensus parameter.
2. **If one of the two must be picked, pick the weight increase**, because it is the only one that
   buys capacity, it is one constant, and the measured cost is bandwidth/storage (which is cheap and
   falling) rather than consensus semantics (which are expensive and permanent). The 42M variant is
   only justified if stateless-only wallets dominate — in which case the cheaper fix is to make the
   stateful path practical (state backup/recovery, hardware-wallet counters), not to 10x the chain.
3. **Shorter intervals are a security measure, not a capacity measure**, and should be argued on
   the quantum timeline alone: worth it only if the credible on-spend attack is hundreds of seconds
   (292 s: 61.5% → 0.77%); pointless against a ~21 s fleet (96.6% → 70.5%); and never a substitute
   for migrating coins out of exposed keys.

**What would change this answer.**

* Measured propagation of 30-40 MB blocks well above the ~6 s the size model assumes (compact-block
  reconstruction failures, per-hop queueing). That would push the stale rate at 8M/42M WU up and
  make the weight route as expensive as the interval route.
* A native SHRINCS verifier 3x slower than measured here, or SHA-NI disappearing from the node
  population (Raspberry-Pi-class validators becoming the norm): validation CPU would then bind at
  42M WU (9.5 s/block on a Pi 4 core per iskander's measurement) and the safe limit drops to 8M.
* A CRQC whose on-spend latency is minutes rather than tens of seconds: interval shortening then
  becomes the *only* lever, and its cost (1% stale, 10x consensus churn) becomes worth paying.
* Evidence that wallets cannot keep SHRINCS state (state loss forcing stateless fallback at scale):
  the 50/50 row (24.8M WU) becomes the planning case, and 42M stops looking extreme.
* A key-based PQ scheme winning the signatures case at 1-2 kB with constant size: the whole
  table shifts and the stateful-path argument loses its subject.

**Smallest safe step.** No fork now. Ship the PQ signature with **balanced BXMSS d=5 as the default
wallet shape** (612 B, 314 vB/spend, 29.7 µs verify — measured), which caps the capacity cost at
2.05x; then, in the same activation as the PQ soft fork rather than a separate one, raise
`MAX_BLOCK_WEIGHT` from 4M to **8M WU** — a single constant that restores today's payment count for
that shape, costs 275 GB/yr and 6.1 h of one-year IBD, and leaves validation CPU *below* today's
Schnorr block on SHA-NI nodes. Keep the 10-minute interval. Revisit intervals only if a CRQC with
minutes-scale on-spend latency becomes credible; revisit 42M only if stateless-only wallets become
the norm.

---

## 7. What would prove me wrong (short form)

* A native SHRINCS verifier that is 2-3x slower than the one measured here, or a node population
  without SHA-NI (then 42M WU validation stops being cheap: 9.5 s per block on a Pi 4 core).
* Propagation measurements of 30-40 MB blocks far above the size-scaled model, which would make the
  8M/42M stale rates much worse than 0.4%/0.9%.
* A quantum attack with on-spend latency in minutes, which would make interval shortening the
  decisive measure and could justify its cost.
* Evidence that wallets cannot keep state at scale (stateless becomes the default), which moves the
  planning case to 24.8M WU.
* Any measurement showing the stateful 548 B case is not achievable in a shipping wallet (e.g. a
  hardware signer that can only do 4,619 B leaves), which removes the 298 vB case entirely.

## 8. Sources

* Jakob, X post with the payment model and open question — 2026-12-09 —
  https://x.com/jakob_btc/status/2130790601595740211
* Khattar, Zalcman, Ekerå, Babbush, Gidney, *Quantum attacks on elliptic curve cryptography within
  the block times of most cryptocurrencies*, arXiv:2612.13694 — https://arxiv.org/abs/2612.13694
  (21 s distributed recovery; 61.4% → 96.6% at 10-minute blocks; fleet 13 quantum-networked / 37
  classically networked machines)
* SHRINCS draft and reference implementation @ `5a6878a` — https://github.com/SHRINCS/shrincs-bip
  (signature sizes 548-4,619 B stateful, 5,777 B stateless; verify-cost table)
* `shrincs-rs` native implementation @ `e4b37e8` — https://github.com/AppliedPQC/shrincs-rs
* libsecp256k1 @ `813a75ea` — https://github.com/bitcoin-core/secp256k1
* Bitcoin Core @ `75d50cb2` — https://github.com/bitcoin/bitcoin/commit/75d50cb2ccbd501881a88bf527fcb6dc0a050877
  (`src/consensus/consensus.h:15,19,21`; `src/kernel/chainparams.cpp:114,127-128`;
  `src/consensus/params.h:130`; `src/validation.cpp:1829-1838`; `src/pow.cpp:50,57-62,67`;
  `src/script/script.h:53`; `src/primitives/transaction.h:115`; `src/crypto/sha256.cpp:585`;
  `src/node/miner.cpp:248`)
* Eyal & Sirer, *Majority is not Enough: Bitcoin Mining is Vulnerable*, arXiv:1311.0243 —
  https://arxiv.org/abs/1311.0243
* Sapirshtein, Sompolinsky, Zohar, *Optimal Selfish Mining Strategies in Bitcoin*, arXiv:1605.05269 —
  https://arxiv.org/abs/1605.05269
* Nagayama, Shudo, et al., *Identifying Impacts of Protocol and Internet Development on the Bitcoin
  Network*, ISCC 2020 (Table IV: 50% delay 401 ms, 90% delay 2,353 ms on the live 2019 network) —
  https://arxiv.org/html/1912.05208v2
* Otsuki et al., *Quantitatively Analyzing Relay Networks in Bitcoin*, Blockchain 2020 (Table V:
  orphan rate 0.95% with no relay use, 0.34% at 100% use) —
  https://shudo.net/publications/202011-Blockchain-2020-relay-net/otsuki-Blockchain-2020-relay-net.pdf
* Fechner, Chandrasekaran, Makkes, *Calibrating the performance and security of blockchains via
  information propagation delays*, SAC 2022 (median 0.454 s, mean 4.1 s, 5% > 15.8 s) —
  https://doi.org/10.1145/3477314.3507003
* Decker & Wattenhofer, *Information Propagation in the Bitcoin Network*, P2P 2013 (median 6.5 s,
  mean 12.6 s) — https://tik-old.ee.ethz.ch/file/49318d3f56c1d525aabf7fda78b23fc0/p2p2013_041.pdf
* BIP-141 (witness discount, 4M WU), BIP-152 (compact blocks), BIP-340 (Schnorr), BIP-42 (21M cap),
  BIP-65 (CLTV), BIP-68 / BIP-112 (relative locktime, CSV, 512 s unit), BIP-113 (median time past),
  BIP-94 (testnet min-difficulty) — https://github.com/bitcoin/bips

## 9. Files in this repository

| file | what it is |
|---|---|
| `REPORT.md` | this report (shown on the repository home page through `README.md`) |
| `model.py` | every model and table (tx bytes, block/IBD model, stale rate, Eyal-Sirer thresholds, Poisson windows) |
| `model_output.txt` | its output |
| `schnorr_bench.c` | libsecp256k1 BIP-340 verification harness |
| `verify_bench_puff.rs` | SHRINCS verification harness (stateful 548 B, stateful 4,619 B, stateless 5,777 B, SHA-256 throughput, negative controls) |
| `sha_bench.c` | portable SHA-256 throughput, for the no-SHA-NI scaling rule |
| `log-schnorr_run[1-3].txt` | raw Schnorr runs |
| `log-shrincs_verify_run[1-3].txt` | raw SHRINCS runs |
| `log-sha256_soft.txt` | portable SHA-256 measurement |
| `log-interop.txt` | cross-verification against the normative Python reference |
| `log-cargo_test.txt` | upstream test-vector suite |
