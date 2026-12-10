# Bigger blocks vs shorter block intervals for a SHRINCS-era Bitcoin

**Pathways Lead: `lead_0mxgxt4w4e19ad3d3cdf5efec`** (case `tradeoffs`, handle `quantumnico`, filed 2026-12-10T02:27:52Z)
**AIBTC bounty: `mxgw3doj4cfdb83c3a4a`**
Pathways review of that Lead: `dead_end` (repeat of publius.btc's verified tree-shape Lead and of the "weight not interval" Leads). The measurements below stand on their own and are what this entry asks to be judged on.
Full report: **[REPORT.md](REPORT.md)** · models: `model.py` → `model_output.txt` · harnesses: `schnorr_bench.c`, `verify_bench_puff.rs`

Measured on real implementations (AMD EPYC 9R14 Zen 4 vCPU, 2.6 GHz, SHA-NI; libsecp256k1 `813a75ea`;
SHRINCS draft `5a6878a` through the native `shrincs-rs` `e4b37e8`, cross-verified in both directions against
the normative Python reference, 6/6 and 18/18; medians of three runs):

| scheme | sig B | verify µs | ns/byte | vs Schnorr per byte |
|---|---|---|---|---|
| BIP-340 Schnorr | 64 | 36.47 | 569.9 | 1.0 |
| SHRINCS stateful, leaf 0 | 548 | 29.68 | 54.2 | 10.5x cheaper |
| SHRINCS stateful, deepest leaf | 4,619 | 60.73 | 13.1 | 43.3x cheaper |
| SHRINCS stateless | 5,777 | 164.56 | 28.5 | 20.0x cheaper |

Headline results:

* The post's ">6x cheaper to verify per byte" **holds** (10.5x / 20.0x here), but it is a machine constant:
  κ (compressions per Schnorr verify) is ~970 here and ~417 on a Pi 4. **Per signature, stateful SHRINCS is
  0.81x a Schnorr verification; stateless is 4.5x.** Validation CPU is not the constraint — bytes are.
* Weight needed to restore today's payment count: **7.8M WU** (stateful 548 B), **8.2M** (balanced BXMSS d=5),
  **24.8M** (50/50), **34.3M** (stateful wallet at a deep leaf: 4,619 B signature → **1,316 vB** per spend),
  **41.8M** (stateless). The post's "~42M" is exactly the stateless case; **298 vB is the stateful path's best
  case**, not its average — the tree shape decides, and balanced d=5 (612 B) should be the default.
* 8M WU: 275 GB/yr chain, 6.1 h to sync a year at 100 Mbit/s. 42M WU: 2,066 GB/yr, 45.9 h.
* Shorter intervals gain **no capacity**; they cut the 292 s on-spend attack from 61.5% to 0.77% (10 min → 1 min)
  but barely move the 21 s attack (96.6% → 70.5%), at 0.34% → 0.94% stale rate and 10x the fork races.
* The post's 70.5% and 95.1% **reproduce exactly** — both are the 21 s attack at one-minute blocks
  (`e^-21/60` and `1-e^-0.35(1+0.35)`), not a 21 s vs 292 s comparison.

**Verdict:** the two options are not substitutes. Take the weight increase (8M WU, one constant) with the PQ
activation, make balanced BXMSS d=5 the wallet default, and keep 10-minute blocks; interval shortening is a
security measure that only a minutes-scale quantum timeline could justify.

What would prove this wrong is in [REPORT.md §7](REPORT.md#7-what-would-prove-me-wrong-short-form);
sources with dates and full URLs are in [§8](REPORT.md#8-sources).

---

### Files

| file | what it is |
|---|---|
| `REPORT.md` | the full report: method, measurements, all models, verdict, what would prove it wrong, sources |
| `model.py` / `model_output.txt` | every model and table (tx bytes, block/IBD model, stale rate, Eyal-Sirer thresholds, Poisson windows) and its output |
| `schnorr_bench.c` | libsecp256k1 BIP-340 verification harness |
| `verify_bench_puff.rs` | SHRINCS verification harness (548 B, 4,619 B, 5,777 B, SHA-256 throughput, negative controls) |
| `sha_bench.c` | portable SHA-256 throughput, for the no-SHA-NI scaling rule |
| `log-*.txt` | raw output of every run, plus the upstream test-vector suite and the cross-verification against the Python reference |
