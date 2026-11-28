# E3: failed failover trials

Counts: `python analysis/e3_failures.py` (writes `results/summary/E3_failures.json`). This note gives
the explanation only; it deliberately contains no hand-typed numbers.

Failed trials are kept in `failover.csv` with `success = 0` and an `error` class, are reported per
configuration in T4, and are excluded only from the latency statistics (which are computed over
successful trials). Three error classes occur in the reported run.

## 1. `PrematureFailure` (the large majority)

**What it means.** RSU-A was declared failed by the heartbeat monitor *before* CTRL_KILL was sent, i.e.
while RSU-A was still running (`src/net/failover.py`, `run_trial`). The trial is aborted; no failover
time is recorded.

**Evidence that these are false positives caused by link latency, not protocol or RSU faults:**
- The failure rate falls as the detection budget `hb_interval_ms × hb_miss_count` grows. It is highest
  at the most aggressive setting (50 ms × 2) and zero at the most conservative one (200 ms × 3).
  Failures are not more frequent in the RSU-B-loaded block, and RSU-A is unloaded in E3.
- In most premature trials every heartbeat that was sent was eventually answered (`hb_replies ==
  hb_sent`): the replies arrived late, not never. A single Wi-Fi delay spike longer than the budget is
  enough to trigger the miss rule (`src/net/heartbeat.py`).
- The Wi-Fi echo RTT measured in E2 (`ping.csv`) has a tail reaching the order of the smallest budgets
  (connect + echo), while its median is far below them.
- The RSU-host log (`rsus.log`) shows no RSU-A error. Its only rejections are a few stale
  (`TimestampError`) handshakes from the RSU-B *background* generator, not from measured trials.

**Interpretation for the paper.** This is the expected trade-off of heartbeat detection over a
contention-based link: a shorter budget lowers t_detect but raises the false-alarm rate. It is a
property of the testbed's heartbeat parameters and Wi-Fi, not of B-FAIL's authentication.

**Limitation of the data.** For failed trials the run did not record *which* rule fired (`missed` vs
`closed`); `detect_cause` was written only on the success path. This is fixed for future runs. The Pi's
Wi-Fi power-save state was also not recorded in `meta.json`. Power save is a known source of such
spikes, so it cannot be ruled out or confirmed for this run.

## 2. `ConnectionRefusedError` (isolated trials)

The vehicle's initial handshake with RSU-A was refused (`t_handshake_a = 0`, no heartbeat sent). Each
case directly follows a successful trial, and the next trial succeeds again. The most likely cause is a
race in the harness: RSU-A is killed and restarted after every trial (`rsu_a_restart_delay_ms`), and
`wait_port` (`bench/failover.py`) can succeed against the exiting RSU-A before its listening socket is
closed. These are harness failures, not authentication failures.

## 3. `NoHeartbeatReply` (single trial)

No heartbeat reply arrived before the kill was due. The case has the 200 ms interval and a kill delay
close to one interval, so only one or two heartbeats were in flight. It has the same root cause as (1):
a reply delayed past the kill time.

## Background load (not a trial failure, but a limitation)

The loaded block ran with an offered RSU-B background rate of 200/s. The background generator runs on
the same Pi (CPU pinned at 600 MHz, D19) as the measured vehicle. It could not reach the offered rate,
some of its own handshakes failed (`OSError`; `TimestampError` because MSG1 went stale while the
generator lagged), and it competes with the measured vehicle for CPU. Following D14, T4 and F1
therefore label this block by the **achieved** rate, with the offered rate in parentheses, and list
the failed / total background handshakes. The numbers come from `bgload_rate200.json` and are stored
in `stats_T4_*.json` (`rsu_b_load`). The loaded condition is a light load on RSU-B. Background
failures are not counted as trial failures: measured trials use a separate vehicle and connection.

## What was not observed

No trial failed in protocol verification (no `TimestampError`, `MDMismatch`, `SignatureInvalid`,
`UnknownVehicle`, `RSUKeyMismatch`), and no `DetectTimeout` occurred: once RSU-A was really killed, it
was always detected and the failover to RSU-B always completed.
