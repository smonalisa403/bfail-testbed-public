# Testbed measurement methodology

This is the measurement plan the benchmarks in `bench/` and the analysis in `analysis/` follow:
Raspberry Pi (OBU) + laptop (RSUs), per-primitive times with 1000 iterations, raw values kept for every
iteration, no power figures derived from PSU nameplate ratings, no average-only reporting, no
extrapolated scalability curves, and every library version recorded. It was written before the
reported runs; where the runs differ from it, `DECISIONS.md` and `README.md` describe what was run (see
"Deviations from the plan" at the end).

## Common rules for every experiment
- Timer: `time.perf_counter_ns()`. Raw per-iteration values are stored in ns (CSV), never only aggregates.
- Inputs: fresh random inputs for every iteration, generated BEFORE the timed region.
- Warm-up: 100 un-recorded iterations before each measured block.
- `gc.disable()` inside timed loops; re-enabled afterwards.
- Repeats: 5 independent runs × 1000 measured iterations (5 runs give run-to-run spread).
- Statistics reported (analysis/stats.py): mean, sd, median, p5, p95, min, max, 95% CI of the mean
  (bootstrap, 10 000 resamples), run-to-run coefficient of variation.
- Before/after every run, `bench/sysinfo.py` writes `meta.json`: hostname, CPU model, cores, freq governor,
  current frequency, RAM, OS + kernel, Python version, versions of all libraries, git commit hash, config
  file hash, UTC start/end; on the Pi also `vcgencmd measure_temp`, `measure_clock arm`, `get_throttled`.
  If `get_throttled` != 0x0 after a run, the run is marked invalid.
- Pi: governor set to `performance`, no other workloads.
- Output path: `results/raw/<hostname>/<experiment>/<UTC-timestamp>/`.

## E1 — Primitive benchmarks (Pi and laptop)
Option A (B-FAIL's own operations):
| Symbol | Operation | Library call |
|---|---|---|
| Th | SHA-256 over 32, 64, 128, 256 B (headline: 64 B) | hashlib.sha256 (D9) |
| Tecm_fixed | k·G, random k | library generator table: `_curves["P-256"].G` * int (D8) |
| Tecm_var | k·P, random k and random P | EccPoint * int |
| Teca | P + Q | EccPoint + EccPoint |
| Tmm / Tmadd | a·b mod q / a+b mod q (256-bit) | gmpy2 |
| Tpd | decode + validate compressed point | EccPoint import |
| Trng | 32 random bytes | Crypto.Random |
| Tlookup | credential store lookup (dict, sqlite) | store.py |
| T_sig_ra | ECDSA-P256 verify (optional record check) | Crypto.Signature.DSS |

Cross-check: SHA-256 also with pycryptodome and `cryptography`.

Comparison primitives (operations of other schemes, not used by B-FAIL; same harness). As implemented
in `bench/primitives.py` (definitions also recorded in each run's `meta.json`):
| Symbol | Operation |
|---|---|
| Tbp | optimal ate pairing on BLS12-381, random P in G1, Q in G2 (py_arkworks_bls12381; optional import) |
| Tex | gmpy2.powmod, random odd 3072-bit modulus, random 256-bit exponent |
| Tmi | gmpy2.invert modulo the P-256 group order, random non-zero input |
| Taes_enc / Taes_dec | AES-256-GCM (pycryptodome), 128 B message, 32 B key, 12 B nonce, fresh cipher object per call |
| Tecies_enc / Tecies_dec | ECIES-P256: R = e·G, Z = e·PK, K = SHA-256(x(Z) ‖ 00000001) (SEC 1 v2, ANSI-X9.63 KDF), AES-256-GCM, 128 B |

`bench/primitives_cmp.py` (E1b) additionally measures map-to-point and G1 operations on BLS12-381 and
AES-128-GCM.

Also benchmarked: the composite steps without network (login, vehicle Step-1, RSU Steps 2–4, vehicle
Step-5), giving "predicted from primitives" vs "measured composite".

## E2 — Handshake over the network
Vehicle client ↔ RSU server, N = 1000 handshakes × 5 runs. Per handshake record (ns):
vehicle: t_login, t_step1, t_send1→recv2, t_step5; RSU: t_step2, t_lookup, t_step3, t_step4.
Only same-machine clocks are used for durations; timestamps taken on two machines are never subtracted.
Total = vehicle wall time from start of Step-1 to SK' established. Also recorded: ping RTT (100 pings)
and message sizes. Composite estimate with ledger: total − t_lookup + Caliper GetVehicle latency (taken
from the paper's existing Table VI, cited, clearly labelled "estimate").

## E3 — End-to-end failover
1. Vehicle authenticated with RSU-A, heartbeating. 2. RSU-A process stopped. 3. Vehicle detects (missed
heartbeats), selects RSU-B (beacon/static), runs the handshake (OBU already logged in, or with login if
`login_on_failover`) and establishes SK with RSU-B.
Recorded: t_detect (stop → declared failed; depends on heartbeat parameters — every combination of
hb_interval ∈ {50,100,200} ms and hb_miss ∈ {2,3}), t_discover, t_handshake, t_total.
200 failover trials per configuration.

## E4 — Scalability
(a) Failover storm: RSU-A serves N ∈ {1, 10, 50, 100, 200, 500} vehicles; RSU-A is stopped; all fail over
to RSU-B. Vehicles are processes on the load-generator host; each pre-computes MSG1 inside the ΔT window
(models parallel real vehicles). Reported: time until all N are authenticated, per-vehicle latency
median/p95, RSU-B CPU utilisation, failures. 10 trials per N.
(b) Registered vehicles: credential store with 10^3, 10^4, 10^5, 10^6 entries (dict and sqlite): lookup
latency and single-handshake RSU latency.
(c) RSU throughput: authentications/s with 1, 2, 4, … worker processes up to the core count.
No extrapolated curves; every plotted point is measured.

## E5 — Energy on the Pi (not run; see Deviations)
Planned meter: inline USB-C meter between PSU and Pi, logging ≥ 10 Hz to CSV (meter model + firmware in
meta.json).
- Idle baseline: 60 s with the benchmark process loaded but sleeping.
- Each primitive / composite / handshake loop runs ≥ 20 s continuously; the script writes phase markers
  (UTC start/end) to `markers.json` for alignment with the meter CSV (trim ±1 s at both ends of each
  phase).
- Energy per op = (mean P_active − mean P_idle) × phase duration / ops in phase. Also total power.
- Radio: separate phase sending MSG1-sized frames in a loop → incremental energy per transmitted byte.
- Laptop: if `/sys/class/powercap/intel-rapl:0/energy_uj` is readable, package energy; otherwise
  "not measured (mains-powered RSU)".
V×I nameplate ratings are never used.

## E6 — Wire sizes
Real frames are captured and bytes per message reported: application payload and on-the-wire size
including TCP/IP headers.

## Analysis outputs (analysis/)
- `tables.py`: LaTeX tables — T-setup, T-primitives (Pi | laptop: mean±sd, median, p95), T-handshake
  breakdown, T-failover, T-scalability. 4 significant digits, units in headers.
- `figures.py`: vector PDF figures — failover time breakdown (stacked bar), latency CDF, storm completion
  vs N, throughput vs workers. Colour-blind-safe palette, readable at single IEEE column width.
- `check_consistency.py`: compares predicted (primitive costs × operation counts) with measured
  composites and lists any throttled/invalid runs. Internal check only.

## Deviations from the plan
These are the known differences between the plan above and the reported runs; the source of each is given.
- **Pi clock and cooling:** the Pi had no heatsink/fan and was pinned at 600 MHz after runs at 1.5 GHz
  hit the SoC soft temperature limit; those runs are excluded (README "Hardware and software", D19).
- **Stopping RSU-A (E3):** RSU-A is stopped by a testbed control message from the vehicle, and
  t_detect is measured on the vehicle's clock from sending it (D6).
- **Warm and cold conditions (E2) and achieved-rate labels (E3):** D14.
- **E4d:** RSU latency under open-loop background load was added (`bench/load_latency.py`, D14).
- **No clock synchronisation:** the isolated testbed network has no NTP; no reported quantity subtracts
  timestamps from two machines (D18).
- **E5 energy:** not run, because no energy meter was available; no energy numbers are reported (README
  "Limitations").
- **Comparison primitives:** the rows above were added to E1 after the reported runs; the reported runs
  contain only Option A rows (D7).
