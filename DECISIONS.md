# Design decisions (binding)

These decisions settle points the protocol specification (`docs/PROTOCOL_SPEC.md`) and the measurement
plan (`docs/METHODOLOGY.md`) leave open. None of them change the protocol's cryptography. Each entry is
dated.

## D1 — Replayed MSG1
- **Default:** only a stale replay is rejected. A MSG1 whose T1 is outside ΔT raises `TimestampError`.
- **Optional:** an RSU replay cache keyed on (T1, M_D), with entries expiring after ΔT. A MSG1 already seen
  in the cache raises `ReplayDetected`.
  - It sits behind a config flag that is **off** by default.
  - It is a testbed addition and must be stated as such wherever it is used.

## D2 — PU_V check at the RSU (Step-2)
The RSU looks up the vehicle by ID' and requires the stored PU_V to equal the PU_V carried in MSG1.
If the ID is missing or the keys differ, it raises `UnknownVehicle`.

## D3 — PU_R check at the vehicle (Step-5)
The vehicle uses the PU_R it took from the beacon or the static list. If the PU_R in MSG2 differs, it
raises `RSUKeyMismatch`.

## D4 — What the OBU holds (testbed assumption)
ID_V and the PIN are entered at login. Besides ⟨PID_V, M_V, N_V, O_V⟩, the OBU also stores PU_V and σ_V.
This is a **testbed assumption** and must be labelled as one in the code and in every output.

## D5 — Cited constants
`config/cited_constants.yaml` holds values taken from the existing paper, such as the Caliper GetVehicle
latency from Table VI.
- Each value has a citation field.
- The placeholders are left empty; the author fills in the values; no script ever writes them.
- Any result derived from them is labelled **"estimate"**.

## D6 — Measuring t_detect (E3)
- **Primary:** the vehicle sends a control message that kills RSU-A, and measures t_detect on its own clock,
  from sending that message to declaring RSU-A failed.
- **Secondary, logged as a separate field:** the time from the last good heartbeat reply to declaring
  RSU-A failed.

## D7 — Accepted defaults
- **ID_R encoding:** an RSU name such as "RSU-A" becomes zero-padded ASCII, 20 bytes long.
- **Errors:** H_q returning 0 raises `HashToZero`. In Step-5, S' == 0 or S' ≥ q raises `SignatureInvalid`.
- **RA signature:** ECDSA-P256-SHA256 with deterministic signing (RFC 6979).
- **Fixed- vs. variable-base:** check that k·G and k·P really differ in pycryptodome, and report it if they
  don't (checked during development). Superseded by D8: in the first benchmarks they did NOT differ (see D8).
- **Python 3.9:** code must run on 3.9 (`from __future__ import annotations`, no `match`, no runtime `X | Y`,
  ruff target py39).
- **Clocks:** T1/T2 are whole seconds; in Phase 2 the Pi and the laptop are synchronised with chrony.
- **Storm (E4a):** a MSG1 that goes stale is reported as a failure, and ΔT is never widened. The simulated
  vehicles run as a pool of processes with asyncio tasks, and that layout is recorded.
- **Throughput (E4c):** `rsu_server.py` takes a `--workers` option.
- **Stack:** pyyaml is part of the stack. `meta.json` needs a git repository so it can record the commit hash.
- **Option B:** deferred at first, because Tex and Tpk(enc) depend on the cited schemes. Update
  (2026-11-26): Tbp, Tex, Tmi, AES-256-GCM and ECIES-P256 were added to E1 as comparison rows; their
  definitions are in `bench/primitives.py` and `docs/METHODOLOGY.md`. The reported runs predate them.
- **Registration-only values:** PID_V, PID_R, C_R and σ_R are computed as the paper specifies and not used
  anywhere else.

## D8 — Fixed-base scalar multiplication (2026-11-20)
`mul_fixed` uses the library's precomputed generator table (standard practice); math unchanged.
- Found during development: with pycryptodome 4.5.0 the table is used only when multiplying the curve's own
  generator object (`Crypto.PublicKey._point._curves["P-256"].G`). The old `ec.G`
  (`ECC.construct(d=1).pointQ`) has the same coordinates but no table, so k·G cost the same as k·P.
- `ec.mul_fixed` now multiplies that generator object. If pycryptodome's internal registry is
  unavailable it falls back to `ECC.construct(curve, d=k).pointQ`, which also uses the table.
  `ec.FIXED_BASE_IMPL` names the active path and is written to E1's meta.json.
- Tests: the result equals the old `G * k`, the fallback and OpenSSL (`cryptography`) for k = 1, 2,
  q−1 and 200 random k. Operation counts are unchanged.

## D9 — SHA-256 implementation (2026-11-20)
`hashing.H` / `hashing.H_q` use stdlib `hashlib.sha256` (OpenSSL) instead of pycryptodome's
`SHA256`. The output is identical: tests compare it with pycryptodome, `cryptography` and the
FIPS 180-2 "abc" vector. E1 keeps the pycryptodome and `cryptography` SHA-256 rows as cross-checks;
the `Th` row is `hashing.H`. Operation counts are unchanged.

## D10 — Local store keeps PU_V uncompressed (2026-11-20)
The local store keeps PU_V uncompressed to minimise substitute-store overhead; the ledger cost is
reported separately as the cited Caliper estimate.
- `SqliteStore` stores PU_V as x || y (64 bytes, `encoding.ser`). On read the point is rebuilt with
  `store.pu_from_store`: length check, x, y < p, the curve equation y² = x³ + ax + b (mod p), then
  `EccPoint(x, y)`. Malformed or off-curve rows raise `InvalidPoint`.
- Reason: during development, ~93% of a sqlite lookup (~98 of ~106 µs) was decompressing the stored point.
  The SQL query took ~5 µs; the connection, primary-key index and statement cache were already in
  place. After the change the lookup takes ~12.7 µs (laptop, store of 1000).
- A store file in the old 33-byte format is rejected and must be regenerated with
  `python -m net.ra_setup --force`. MSG1/MSG2 points on the wire stay SEC1-compressed (unchanged).

## D11 — Multi-worker RSU shares one listening socket (2026-11-20)
`rsu_server.py --workers W` (E4c, and RSU-B in E4a if `storm.rsu_b_workers` > 1) runs W worker
processes, each with its own store copy.
- **Default `--listen shared`:** the parent binds ONE listening socket and passes it to every worker
  (`pass_fds`). Each worker accepts on it, and the kernel spreads connections over the workers in the
  same way on macOS and Linux.
- **Optional `--listen reuseport`:** each worker binds the port itself with SO_REUSEPORT.
- Found during development on the laptop (macOS 15, Darwin 24.6), W = 2, 240 handshakes:
  - reuseport sent **all** connections to one worker (0 / 241);
  - shared spread them (138 / 103).

  On Linux, SO_REUSEPORT load-balances. The shared socket is used on both so that the RSU host
  (macOS laptop) scales.
- Per-worker CSV/JSON report connections, `os.times()` and `process_time_ns`, so the spread and the
  CPU use are visible in every run.
- `--allow-kill` requires W = 1, because CTRL_KILL would end only one worker.

## D12 — E4 testbed simplifications (2026-11-20)
- **Storm (E4a):** after RSU-A is gone, each vehicle precomputes MSG1 for RSU-B inside ΔT. All N are
  then released at one instant t0, and each connects, sends MSG1 and runs Step-5. Detection is not
  part of E4a (it is measured in E3). A stale MSG1 counts as a failure (D7).
- **Store scale (E4b):** all entries except one are **synthetic** fillers: a random 20-byte ID, a
  valid random PU_V = k·G, and an **empty σ_V** (no RA signature; `verify_record_sig` is off, as in
  the paper's count). The measured vehicle is a real registered one. Labelled in every output.
- **RSU CPU utilisation (E4a/E4c)** = Δ`process_time_ns` / Δ`perf_counter_ns` over
  [first MSG1 received, last reply written], from the RSU's own rows (RSU clock only).
  `os.times()` is also recorded, but on Linux it resolves only to 10 ms.

## D13 — Point encodings computed once (2026-11-20)
Point coordinates/encodings are computed once per point and reused; the infinity check uses a shared
constant; protocol math and hash inputs are unchanged (verified by golden vectors).
- Found with the internal consistency check: pycryptodome 4.5.0 does not cache affine
  coordinates. Every `P.x` / `P.y` / `P.xy` is a full projective → affine conversion (one field
  inversion, ~9.6 µs on the laptop), so `ser(P)` cost two; `is_point_at_infinity()` builds a new
  `EccPoint(0, 0)` each call (~5.2 µs). Together they were ~90–140 µs per step not covered by the
  operation counts.
- `encoding.enc_point(P)` reads `P.xy` once → `EncPoint(point, x, y, ser)`. Long-lived keys carry
  theirs in the state dataclasses, filled where the key enters: `RSUState.pu_r_enc` (registration /
  state load), `OBUState.pu_v_enc` → `VehicleSession.pu_v_enc` (login), `VehicleRecord.pu_v_enc`
  (registration; the sqlite store builds it from the stored x || y, D10, with no conversion),
  `BeaconEntry.pu_r_enc` (vehicle side). Per handshake, X (Step-1) and X' (Step-2) are encoded once
  and carried in `VehicleAuthState.x_enc` / `RSUAuthState.x_p_enc`; Z / Z' once per step.
- Where a hash uses a key that the protocol has already checked equal to another (Step-3: stored
  PU_V = MSG1's PU_V, D2; Step-5: MSG2's PU_R = beacon PU_R, D3), the cached encoding of the
  checked-equal key is used: the bytes are identical.
- A cached `EncPoint` is kept only if it wraps the very same point object; otherwise it is
  recomputed (e.g. after `dataclasses.replace`), so it can never be stale.
- Verification: `tests/test_golden.py` replays 20 seeded handshakes generated from the committed
  code before the change (tests/golden/handshake_vectors.json): registration and login outputs,
  MSG1/MSG2 bytes, SK, SK' and the ordered list of EVERY SHA-256 input per step are byte-identical.
  Operation-count tests unchanged.
- O4: E1 reports `Tconv` (one affine conversion) and `Tinf` (infinity check) as implementation
  rows; `analysis/check_consistency.py` counts them per step and adds them to the prediction. They
  are never folded into Th / Tecm / Teca.
- Measured effects: E1 composites, E2–E4 latencies and E4b dict memory (one `EncPoint` per record)
  change; all experiments must be re-run after this change. `bench/primitives.py` `C_vehicle_step1`
  passes `rsu.pu_r_enc` (PU_R with precomputed encodings), as the network client passes the
  beacon's `pu_r_enc`.

## D14 — Warm and cold conditions are both reported (2026-11-20, revised the same day)
Report warm and cold conditions; no artificial CPU spinning.
- **Rationale:** in B-FAIL's network model the backup RSU is the neighbouring RSU serving its own
  region, so it is normally busy (**warm**); **cold** = light-traffic region.
- Found during development: after ≥ 50 ms of idle time every step on both the vehicle and
  the RSU runs ~3× slower on the laptop (macOS; most likely CPU clock ramp-down). Back-to-back
  handshakes ≈ 1.5 ms, after idle ≈ 5 ms. macOS QoS (`taskpolicy -t 0 -l 0`, `-c utility`) had no
  effect; a spinning process removed it, but spinning is artificial and is NOT used.
- **E2:** `handshake.gap_ms` (default `[0, 500]`): an untimed sleep before every handshake;
  0 = warm (back to back), > 0 = cold. Each gap is its own block of runs; every row carries
  `gap_ms`; T3 reports the conditions side by side. Warm uses `bench.runs` × `bench.iterations`;
  each cold gap uses `handshake.cold_handshakes` (default 1000) in total over the runs.
- **E3 labels (revised):** conditions are named by the actual RSU-B background rate
  ("RSU-B load 0/s", "RSU-B load X/s"), never "warm"/"cold". Reason: a quick dry run showed
  20/s does not warm RSU-B (mean gap 50 ms ≥ the idle threshold): RSU-B Step-2 569 µs at 20/s vs
  677 µs at 0/s vs 192 µs in E2 warm.
- **E3 loads:** `[0, failover.rsu_b_warm_rate]` auth/s; `rsu_b_warm_rate` defaults to **200
  (provisional)**. A separate background load-generator process runs normal failover
  authentications against RSU-B from other registered vehicles (vehicle indices ≠ the measured
  one; Poisson arrivals, seed recorded) during the trials. It starts once per loaded block and
  runs `rsu_b_background_warmup_ms` (default 1000) before the first trial; its rows go to
  `bgload_rate<R>.csv`. It runs on the vehicle host as its own process, so it never shares the
  measured vehicle's event loop. **After Phase 2's E4d, `rsu_b_warm_rate` is set to the lowest
  offered rate whose RSU Step-2/3/4 medians are within 10 % of E2 warm, and that choice is
  recorded here.**
  **Decided (2026-11-24): label by achieved rate.** The reported E3 run used the provisional
  offered rate of 200/s, and E3 is not rerun. On the Pi, the background generator reached a much
  lower achieved rate, and some background handshakes failed. The generator shares the Pi (CPU
  pinned at 600 MHz, D19) with the measured vehicle. E3 conditions are therefore labelled
  "<achieved>/s (<offered>/s offered)" in T4 and F1. The achieved rate (background handshakes
  started / block duration, vehicle-host clock) and the failed / total background handshakes
  come from `bgload_rate<R>.json` (bench/failover.py); `analysis/tables.py` shows both and
  stores them in `stats_T4_*.json` (`rsu_b_load`). A loaded block without that file stops the
  analysis instead of falling back to the offered rate. E4d (T5d) also reports achieved rates.
  The 10 % warm-rate rule above was not applied, because none of the E4d rates met it on this
  testbed (T5d last column).
- **E3 trials:** `failover.trials_silent` (default 200) per combination with
  detect_on_close = false and `failover.trials_close` (default 100) with true. The old single
  `failover.trials` key is rejected.
- **E3 RSU-B timings:** RSU-B runs with `--csv` (`rsu_B.csv`); `failover.csv` stores the vehicle
  split of the RSU-B handshake (`hs_id_b`, `t_step1_b`, `t_encode_b`, `t_rtt_b`, `t_decode_b`,
  `t_step5_b`; `t_connect_b` as before); joined on `hs_id_b` into `failover_joined.csv`.
- **E4d (`bench/load_latency.py`):** open-loop Poisson background load on one RSU (RSU-A) at
  offered rates `load_latency.rates` (default `[0, 20, 50, 100, 200, 400, 800]` auth/s; P =
  ceil(rate / 200) background processes at rate / P each, other registered vehicles), plus a probe
  vehicle (index 0) doing one handshake every `probe_interval_ms` (200) for `duration_s` (30)
  after `warmup_s` (3). Per rate: probe t_total and the RSU's per-step times for the probe's
  handshakes, achieved background rate in the probe window, failures, and RSU CPU over the window.
  Table T5d, figure F6 (probe median and p95 vs offered rate, log x; 0/s drawn as reference lines).
  Phase 1: local mode only (RSU, probe and background share the laptop). TCP limit on macOS:
  ~550 new connections/s to one destination (2·MSL = 30 s, 16 384 ephemeral ports); failures from
  it are recorded, not hidden.

## D15 — Persistent connections for background / load traffic (2026-11-22, Phase 2 readiness)
- **Background and load traffic** (E3 RSU-B background, E4c load clients, E4d background) runs several
  complete failover authentications per TCP connection: `connections.load_handshakes_per_connection`
  (default 100), then the connection is closed and reopened. A connection serves one handshake at a
  time; concurrent arrivals open more (`src/net/persistent.py`). Any error closes the connection.
- **Measured handshakes** keep a fresh TCP connection each: E2, the E3 trial (RSU-A and RSU-B
  handshakes), E4a storm vehicles, the E4d probe, the E5 handshake phase.
- Reason: with a new connection per handshake, the load host runs into macOS's ~550 new
  connections/s to one destination (2·MSL = 30 s TIME_WAIT, 16 384 ephemeral ports). On the Pi
  the limit differs, but the load must not depend on it.
- The RSU server already read frames in a loop; its rows now carry `conn` / `conn_seq`. Load rows carry
  `conn`, `conn_seq` and `t_connect` (> 0 only when the connection was opened for that handshake). E4c
  `t_lat` therefore includes the connect only for those handshakes.
- Recorded in meta.json (`params.connections`) and in the notes of tables T4, T5c and T5d. Protocol and
  messages unchanged. E4c / E4d results made before D15 used fresh connections; tables built from them
  say so.

## D16 — Two-host operation without SSH; clock check (2026-11-22, Phase 2 readiness)
- **Layout:** RSU-A and RSU-B on the MacBook (RSU host); vehicle, probe and load generators on the Pi
  (vehicle host). The hosts are operated separately. Code, vehicle credentials and results move by
  USB stick (`tools/make_code_zip.py`, `net.cred_export` / `net.cred_import`, zip of `results/raw`).
- **Coordination only over B-FAIL ports:** the Mac runs `bench/rsu_agent.py` on
  `rsu_host_agent.port`. Each `split` mode on the Pi connects to it and asks it to start or stop a
  fixed role (rsu / failover_rsus / storm_rsus / sink) and to mark time windows. The agent accepts only
  loopback and `rsu_host_agent.allow_from` and never runs a command it is sent. It refuses a run if
  the config SHA-256, the git commit or the beacon fingerprint (RSU public keys) differ between the
  hosts.
- **Pairing and join:** the Pi's run folder `results/raw/<pi>/<exp>/<RUN>` pairs with the Mac's
  `results/raw/<mac>/<exp>_rsu/<RUN>`. After the USB transfer, `bench/split_join.py` runs on the Mac
  and writes the joined files into the Pi's folder (join on hs_id). RSU durations and RSU CPU use
  the Mac's clock only. RSU CPU windows (E4c, E4d) are marked by the agent on its own clock when the
  Pi's message arrives; the error is the one-way network latency and is stated.
- **Clock check:** `bench/clockcheck.py` runs in every `sysinfo.Meta`, on both hosts, and is stored
  in meta.json (`clock`). It combines the NTP daemon status (chrony / timedatectl on the Pi; macOS:
  n/a without admin) with an SNTP offset to the same `clock.ntp_server`. If not synchronised
  (|offset| > `clock.max_offset_ms`, default 100 ms) and `clock.require_sync` (default true), the run
  is refused. A successful check is reused for `clock.cache_s` (120 s) to avoid NTP bursts. Split
  runs also measure the Pi↔Mac offset over the agent port (best of 20 by RTT) into
  `session.peer_clock`, with the same limit. Tests set `require_sync: false` and no server (no
  network in tests).
- **Credentials:** only the first K vehicles' login inputs and OBU state (D4) plus the public beacon
  list go to the Pi. K = the largest need with this config, default 500 from E4a. RSU private keys,
  RSU state, PR_RA and the credential store never leave the Mac (checked on export and import).

## D17 — E5 energy method details (2026-11-22, Phase 2 readiness)
- `bench/energy_phases.py` (Pi): everything is set up first, then idle ≥ 60 s with the process loaded
  and sleeping. Then phases of ≥ 20 s each: Th (64 B), Tecm_fixed, Tecm_var, Teca, Tmm, Tpd, Trng,
  C_login, C_vehicle_step1, C_vehicle_step5 (the same callables as E1, 1000 pre-generated inputs
  used cyclically, gc off), handshake (fresh connection each, RSU-A on the Mac) and radio_tx (real
  189-byte MSG1 frames, TCP_NODELAY, to the agent's discard sink). There is an untimed
  `energy.gap_seconds` rest between phases. Markers are UTC from `time.time()` on the NTP-checked Pi.
- `analysis/energy.py`: the meter CSV is copied unchanged into the run folder as `meter.csv`, with a
  configurable column mapping (`energy.meter_csv`: timestamp + format/zone/offset, power or
  voltage × current, unit scales). 1 s is trimmed at each window edge. Energy per op =
  (mean P_active − mean P_idle) × phase duration / ops; radio_tx is also reported per byte, along
  with P_active. Windows below 10 Hz, phases ≤ 2 × trim and meter model "TBD" are flagged.
  `--rehearsal` markers make every output DRY RUN.
- Ops in the CPU phases include the Python loop overhead around each call (comparable to E1's
  T_timer row). This is stated with the energy table.

## Operation counts are an internal check only
- The operation counts (vehicle 9 Th / 5 Tecm / 1 Teca, RSU 8 / 4 / 1, login 3 Th) are an internal
  correctness test, checked by the test suite.
- The paper reports **measured times only**. It contains no operation counts and no predicted-vs-measured
  comparisons.
- `analysis/check_consistency.py` is an internal sanity check. Its output is not a paper table.

## D18 — No NTP source on the isolated testbed network (2026-11-23)

The testbed router is isolated and serves no NTP, and neither host can reach an
external time server during the runs. `clock.require_sync` is therefore set to
`false`. This does not affect any reported measurement: every duration is taken
from a single host's monotonic clock (`time.perf_counter_ns`), and no quantity is
computed by subtracting timestamps taken on different machines. Cross-host records
are joined by handshake id, not by time. The Pi<->Mac offset is still measured
directly over the agent control port before every run and is still required to be
within `clock.max_offset_ms` (100 ms); the measured offset is stored in each run's
`meta.json` under `session.peer_clock`.

## D19 — Pi CPU pinned at 600 MHz (2026-11-23)

The Raspberry Pi 4B has no heatsink or fan. At the stock 1.5 GHz it reached
70.6 C under benchmark load and the SoC's soft temperature limit engaged
(`vcgencmd get_throttled` = 0x80000), so the core clock varied during a run.
The measurement harness detected this and marked every affected run invalid;
those runs are excluded automatically by `analysis/load.py` and are listed as
EXCLUDED in every analysis output.

For the reported runs the OBU's clock is pinned by setting both
`scaling_min_freq` and `scaling_max_freq` to 600000 with the `performance`
governor. 600 MHz is the SoC's lowest operating point, so the soft limit has no
further action to take and the frequency is constant for the whole run. All
reported Pi measurements were taken in this configuration and
`throttled=0x0` held before and after each of them. The paper reports the
600 MHz operating point in the setup table; absolute OBU times are therefore
conservative with respect to a Pi 4B running at 1.5 GHz.
