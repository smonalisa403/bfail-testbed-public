"""E4d — RSU latency under open-loop background load (docs/METHODOLOGY.md, E4; DECISIONS.md D14).

For every offered background rate R in ``load_latency.rates`` (auth/s):
  1. start a fresh RSU-A (``net.rsu_server --rsu A --csv``, one process);
  2. R > 0: start P background processes (``bench/failover.py bgload --bg-rsu A``), each at R / P
     auth/s with Poisson arrivals, so the merged stream is open-loop Poisson at R. They use other
     registered vehicles (disjoint subsets of indices 1..), never the probe vehicle;
  3. wait ``warmup_s``;
  4. probe: vehicle 0 runs one normal failover authentication (fresh TCP connection, Step-1 ..
     Step-5) every ``probe_interval_ms`` on an absolute schedule for ``duration_s``;
  5. stop the background (each writes its rows) and the RSU (writes its rows on SIGTERM).
Per rate it records: probe rows joined with the RSU's per-step rows on hs_id, the achieved
background rate inside the probe window, failures (background and probe), and RSU CPU utilisation
over the window (Δprocess_time / Δperf_counter from the RSU's own rows, bench/_loadgen.cpu_window).

D14: the result decides E3's ``failover.rsu_b_warm_rate`` after Phase 2 (lowest rate whose RSU step
medians are within 10 % of E2 warm). Every plotted point is measured, nothing is extrapolated.

Modes:
  local  RSU, probe and background on this host (loopback; they share the CPU, stated in meta.json)
  split  Phase 2 vehicle host (D16): probe + background here; RSU-A on the RSU host, started per
         rate by its agent (bench/rsu_agent.py). The agent marks the probe window on the RSU
         host's clock (error = one-way network latency). The probe rows are joined with the RSU's
         rows and the RSU CPU is computed on the Mac after the USB transfer (bench/split_join.py).
  join   OUT --rsu-dir DIR (what split_join.py calls)
Connections (D15): the probe uses a fresh TCP connection per handshake; the background runs on
persistent connections (connections.load_handshakes_per_connection handshakes each), so it no longer
hits macOS's ~550 new connections/s limit (2·MSL = 30 s TIME_WAIT, 16 384 ephemeral ports). Any
failure is recorded, never hidden.

TESTBED: local credential store (dict) replaces the Hyperledger Fabric lookup. OBU stores PU_V/σ_V
(D4). PU_R from the static beacon list (authenticity assumed).

Output: results/raw/<host>/load_latency/<UTC>/
  rate<R>/probe.csv       probe rows (vehicle split + rsu_* step times), one per probe handshake
                          (split: probe_vehicle.csv on the Pi; probe.csv written by the join)
  rate<R>/rsu_A.csv/.json RSU rows (probe + background) and process summary
  rate<R>/bgload_p<i>.csv background rows per process (+ .json summary)
  load_latency_summary.csv one row per rate (orientation; paper numbers come from analysis/)
                          (split: load_latency_summary_vehicle.csv; the join writes the full one)
  meta.json

Usage:  python bench/load_latency.py [local|split] [--rates 0 50 200] [--duration-s 30]
        python bench/load_latency.py join OUT --rsu-dir DIR
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import math
import secrets
import signal
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import _harness  # noqa: E402
import _loadgen  # noqa: E402
import sysinfo  # noqa: E402

from bfail.config import DEFAULT_STATE_DIR, Config, load_config  # noqa: E402
from bfail.errors import BFailError  # noqa: E402
from net.beacon import get_rsu  # noqa: E402
from net.records import write_csv  # noqa: E402
from net.state import load_keys  # noqa: E402
from net.vehicle_client import VehicleClient  # noqa: E402

PROBE_VEHICLE = 0
PER_PROCESS_RATE = 200.0  # auto: one background process per 200 auth/s offered
RSU_COLS = ["outcome", "t_decode", "t_step2", "t_lookup", "t_step3", "t_step4", "t_encode"]
TESTBED_NOTES = [
    "TESTBED: local credential store (dict) replaces the Hyperledger Fabric lookup.",
    "TESTBED ASSUMPTION (D4): OBU stores PU_V and sigma_V besides <PID_V, M_V, N_V, O_V>.",
    "TESTBED ASSUMPTION: PU_R from the static beacon list; authenticity assumed.",
    "Open-loop Poisson background load (separate processes, other registered vehicles); the probe "
    "vehicle runs one handshake every probe_interval_ms (D14).",
    "D15: the background load uses persistent TCP connections (several handshakes each); every "
    "probe handshake uses a fresh connection.",
]
LOCAL_NOTE = "Phase 1 local mode: RSU, probe and background load share this host's CPU (loopback)."
SPLIT_NOTE = (
    "Phase 2 split mode (D16): probe + background on the vehicle host, RSU-A on the RSU host "
    "(started per rate by its agent); RSU CPU over the probe window marked on the RSU host's clock."
)


def load_procs(cfg: Config, rate: float, override: int | None) -> int:
    if rate <= 0:
        return 0
    if override is not None:
        return max(1, override)
    v = cfg.load_latency.get("load_processes", "auto")
    if v in (None, "auto"):
        return max(1, math.ceil(rate / PER_PROCESS_RATE))
    return max(1, int(v))


def split_vehicles(n_registered: int, procs: int) -> list[list[int]]:
    """Background vehicles 1..n-1 (never the probe vehicle 0), round-robin over processes."""
    pool = [i for i in range(n_registered) if i != PROBE_VEHICLE]
    if procs and len(pool) < procs:
        raise SystemExit(f"need >= {procs + 1} registered vehicles (python -m net.ra_setup --k N)")
    return [pool[p::procs] for p in range(procs)]


def start_rsu(args: argparse.Namespace, d: Path) -> subprocess.Popen[bytes]:
    cmd = [
        sys.executable,
        "-m",
        "net.rsu_server",
        "--rsu",
        "A",
        "--state",
        str(args.state),
        "--csv",
        str(d / "rsu_A.csv"),
    ]
    if args.config:
        cmd += ["--config", str(args.config)]
    log = (d / "rsu.log").open("a")
    return subprocess.Popen(cmd, env=_harness.child_env(), stdout=log, stderr=subprocess.STDOUT)


def start_bg(
    args: argparse.Namespace, d: Path, rate: float, vehicles: list[int], seed: int, i: int
) -> subprocess.Popen[bytes]:
    cmd = [
        sys.executable,
        str(REPO / "bench" / "failover.py"),
        "bgload",
        "--bg-rsu",
        "A",
        "--rate",
        repr(rate),
        "--seed",
        str(seed),
        "--csv",
        str(d / f"bgload_p{i}.csv"),
        "--state",
        str(args.state),
        "--bg-vehicles",
        *map(str, vehicles),
    ]
    if args.config:
        cmd += ["--config", str(args.config)]
    log = (d / "bgload.log").open("a")
    return subprocess.Popen(cmd, env=_harness.child_env(), stdout=log, stderr=subprocess.STDOUT)


def stop(proc: subprocess.Popen[bytes], what: str) -> None:
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=60)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise SystemExit(f"{what} did not stop within 60 s") from None
    if proc.returncode not in (0, -signal.SIGTERM):
        raise SystemExit(f"{what} exited with code {proc.returncode}")


async def probe(cfg: Config, args: argparse.Namespace) -> list[dict[str, Any]]:
    """Vehicle 0: one handshake every probe_interval_ms (absolute schedule) for duration_s."""
    client = VehicleClient(cfg, PROBE_VEHICLE, args.state)
    client.login()
    beacon = get_rsu(cfg, "A", args.state)
    loop = asyncio.get_running_loop()
    pc = time.perf_counter_ns
    rows: list[dict[str, Any]] = []
    interval = args.probe_interval_ms / 1000.0
    t0 = loop.time()
    k = 0
    while True:
        due = t0 + k * interval
        if due - t0 >= args.duration_s:
            break
        await asyncio.sleep(max(0.0, due - loop.time()))
        start = pc()
        try:
            _sk, rec = await client.handshake("A", beacon=beacon)
            rows.append({"k": k, "ok": 1, "error": "", "t_start_abs": start, **rec})
        except (BFailError, OSError) as exc:
            rows.append({"k": k, "ok": 0, "error": type(exc).__name__, "t_start_abs": start})
        k += 1
    return rows


def _read_csv(p: Path) -> list[dict[str, str]]:
    if not p.exists():
        return []
    with p.open(newline="") as f:
        return list(csv.DictReader(f))


def finalize_rate(
    d: Path, rows: list[dict[str, Any]], rsu_csv: Path, lo: int, hi: int, summary: dict[str, Any]
) -> None:
    """Join probe rows with the RSU rows on hs_id -> probe.csv; RSU CPU over RSU rows received in
    [lo, hi) on the RSU host's clock (local: same host; split: window marked by the agent)."""
    rsu_rows = _read_csv(rsu_csv)
    by_id = {r["hs_id"]: r for r in rsu_rows if r.get("hs_id")}
    for r in rows:
        s = by_id.get(r.get("hs_id", ""))
        for c in RSU_COLS:
            r[f"rsu_{c}"] = s[c] if s is not None else ""
    write_csv(d / "probe.csv", rows)
    ok = [r for r in rows if str(r["ok"]) == "1"]
    rsu_win = [r for r in _loadgen.read_rsu_rows([rsu_csv]) if lo <= r["t_rx_abs"] < hi]
    cpu = _loadgen.cpu_window(rsu_win)
    summary["probe_unjoined"] = sum(1 for r in ok if r["rsu_t_step2"] == "")
    summary["rsu_cpu_cores"] = cpu.get("cpu_cores")
    summary["rsu_rows_in_window"] = cpu.get("rsu_rows", 0)


def run_rate(
    args: argparse.Namespace, cfg: Config, out: Path, rate: float, ri: int, agent: Any = None
) -> dict:
    d = out / f"rate{rate:g}"
    d.mkdir(parents=True, exist_ok=True)
    ep = cfg.rsu("A")
    procs = load_procs(cfg, rate, args.procs)
    groups = split_vehicles(len(load_keys(args.state)["vehicles"]), procs) if procs else []
    rsu = start_rsu(args, d) if agent is None else None
    handle = agent.start("rsu", rsu="A", sub=d.name) if agent is not None else None
    bgs: list[subprocess.Popen[bytes]] = []
    try:
        if rsu is not None:
            _harness.wait_port(ep.host, ep.port)
        for i, vs in enumerate(groups):
            bgs.append(start_bg(args, d, rate / procs, vs, args.seed + 1000 * ri + i, i))
        time.sleep(args.warmup_s)
        before = sysinfo.snapshot()
        if agent is not None:  # D16: probe window on the RSU host's clock, marked on receipt
            agent.mark(d.name, duration_ns=int(args.duration_s * 1e9))
        rows = asyncio.run(probe(cfg, args))
        after = sysinfo.snapshot()
    finally:
        for i, b in enumerate(bgs):
            stop(b, f"bgload process {i}")
        if rsu is not None:
            stop(rsu, "RSU-A")
        if handle is not None:
            agent.stop(handle)

    ok = [r for r in rows if r["ok"]]
    w_lo = min((r["t_start_abs"] for r in rows), default=0)
    w_hi = w_lo + int(args.duration_s * 1e9)
    bg = [r for i in range(procs) for r in _read_csv(d / f"bgload_p{i}.csv")]
    bg_win = [r for r in bg if w_lo <= int(r["t_start_abs"]) < w_hi]
    summary = {
        "offered_rate": rate,
        "load_procs": procs,
        "achieved_rate": round(len(bg_win) / args.duration_s, 3),
        "bg_in_window": len(bg_win),
        "bg_failed_in_window": sum(r["ok"] != "1" for r in bg_win),
        "bg_errors": sorted({r["error"] for r in bg_win if r["ok"] != "1"}),
        "probe_n": len(rows),
        "probe_ok": len(ok),
        "probe_failed": len(rows) - len(ok),
        "probe_unjoined": None,
        "probe_t_total_median_ns": statistics.median(r["t_total"] for r in ok) if ok else None,
        "rsu_cpu_cores": None,
        "rsu_rows_in_window": None,
        "dir": d.name,
        "bg_connections_opened": sum(
            int(json.loads(p.read_text()).get("connections_opened", 0))
            for p in d.glob("bgload_p*.json")
        ),
    }
    if agent is None:
        finalize_rate(d, rows, d / "rsu_A.csv", w_lo, w_hi, summary)
    else:
        write_csv(d / "probe_vehicle.csv", rows)  # joined with the RSU rows on the Mac
    args.meta.add_run(
        ri + 1, before, after, rate=rate, dir=d.name, load_procs=procs, bg_vehicles=groups
    )
    print(
        f"rate {rate:7g}/s offered, {summary['achieved_rate']:8.2f}/s achieved | probe "
        f"{len(ok)}/{len(rows)} ok, median t_total "
        f"{(summary['probe_t_total_median_ns'] or float('nan')) / 1e3:8.1f} µs | RSU CPU "
        f"{summary['rsu_cpu_cores'] if agent is None else '(after join)'} cores | bg failures "
        f"{summary['bg_failed_in_window']} | bg connections {summary['bg_connections_opened']}",
        flush=True,
    )
    return summary


def _write_summary(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        for r in rows:
            w.writerow({k: json.dumps(v) if isinstance(v, list) else v for k, v in r.items()})


def join(out: Path, rsu_dir: Path) -> dict[str, Any]:
    """Split mode (D16): probe_vehicle.csv + the RSU host's rsu_A.csv per rate -> probe.csv and
    load_latency_summary.csv (RSU CPU over the probe window the agent marked on its clock)."""
    summ = _read_csv(out / "load_latency_summary_vehicle.csv")
    marks = {m["name"]: m for m in json.loads((rsu_dir / "marks.json").read_text())}
    rows_out: list[dict[str, Any]] = []
    missing: list[str] = []
    for s in summ:
        row: dict[str, Any] = dict(s)
        name = s["dir"]
        rsu_csv = rsu_dir / name / "rsu_A.csv"
        m = marks.get(name)
        if m is None or not rsu_csv.exists():
            missing.append(name)
        else:
            probe_rows: list[dict[str, Any]] = list(_read_csv(out / name / "probe_vehicle.csv"))
            finalize_rate(out / name, probe_rows, rsu_csv, m["lo_ns"], m["hi_ns"], row)
        rows_out.append(row)
    _write_summary(out / "load_latency_summary.csv", rows_out)
    stats = {"rsu_dir": str(rsu_dir), "rates": len(rows_out), "rates_without_rsu_rows": missing,
             "rsu_window": "probe window marked by the RSU-host agent on receipt (D16)",
             "probe_unjoined": {r["dir"]: r.get("probe_unjoined") for r in rows_out}}  # fmt: skip
    mp = out / "meta.json"
    if mp.exists():
        meta = json.loads(mp.read_text())
        meta["join"] = stats
        mp.write_text(json.dumps(meta, indent=1, default=str))
    return stats


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("mode", nargs="?", default="local", choices=["local", "split", "join"])
    ap.add_argument("dir", nargs="?", default=None, help="join: the vehicle-host results folder")
    ap.add_argument("--rsu-dir", default=None, help="join: the RSU host's load_latency_rsu folder")
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument("--state", default=str(DEFAULT_STATE_DIR))
    ap.add_argument("--rates", type=float, nargs="+", default=None, help="load_latency.rates")
    ap.add_argument("--duration-s", type=float, default=None, help="load_latency.duration_s")
    ap.add_argument("--warmup-s", type=float, default=None, help="load_latency.warmup_s")
    ap.add_argument("--probe-interval-ms", type=float, default=None)
    ap.add_argument("--procs", type=int, default=None, help="background processes per rate")
    ap.add_argument("--seed", type=int, default=None, help="background RNG seed (recorded)")
    ap.add_argument("--out", default=None, help="output folder (default results/raw/...)")
    args = ap.parse_args(argv)
    if args.mode == "join":
        if not args.dir or not args.rsu_dir:
            ap.error("join needs DIR and --rsu-dir")
        print(json.dumps(join(Path(args.dir), Path(args.rsu_dir))))
        return
    cfg = load_config(args.config)
    ll = cfg.load_latency
    args.rates = args.rates if args.rates is not None else cfg.load_latency_rates
    args.duration_s = float(
        args.duration_s if args.duration_s is not None else ll.get("duration_s", 30)
    )
    args.warmup_s = float(args.warmup_s if args.warmup_s is not None else ll.get("warmup_s", 3))
    args.probe_interval_ms = float(
        args.probe_interval_ms
        if args.probe_interval_ms is not None
        else ll.get("probe_interval_ms", 200)
    )
    args.seed = args.seed if args.seed is not None else secrets.randbits(31)
    out = _harness.out_dir("load_latency", args.out)
    if args.mode == "split":
        import _agent

        with _agent.split_session(cfg, args.state, "load_latency", out) as ag:
            run_all_rates(args, cfg, out, ag)
        print(f"\nRSU rows are on the RSU host. After the USB transfer, on the Mac:\n"
              f"  python bench/split_join.py results/raw/<pi-host>/load_latency/{out.name}")
    else:
        run_all_rates(args, cfg, out, None)


def run_all_rates(args: argparse.Namespace, cfg: Config, out: Path, agent: Any) -> None:
    notes = TESTBED_NOTES + ([SPLIT_NOTE] if agent is not None else [LOCAL_NOTE])
    args.meta = sysinfo.Meta(
        "E4d load vs latency",
        cfg,
        {
            "offered_rates": args.rates,
            "duration_s": args.duration_s,
            "warmup_s": args.warmup_s,
            "probe_interval_ms": args.probe_interval_ms,
            "probe_vehicle": PROBE_VEHICLE,
            "load_processes": {f"{r:g}": load_procs(cfg, r, args.procs) for r in args.rates},
            "arrivals": "open-loop Poisson per process at rate/P (merged: Poisson at rate)",
            "seed": args.seed,
            "rsu": f"RSU-A {cfg.rsu('A').host}:{cfg.rsu('A').port}, one process, fresh per rate"
            + (" (RSU host, started by its agent)" if agent is not None else ""),
            "connections": {
                "probe": "fresh TCP connection per handshake",
                "background": "persistent TCP connections (D15)",
                "load_handshakes_per_connection": cfg.load_handshakes_per_connection,
            },
            "achieved_rate": "background handshakes started inside the probe window / duration",
            "rsu_cpu": "Δprocess_time / Δperf_counter over RSU rows received in the probe window"
            + (" (window marked on the RSU host's clock by its agent, D16)" if agent else ""),
            "run_definition": "one run = one offered rate (snapshot before/after the probe window)",
            "mode": "split (D16)" if agent is not None else "local",
        },
        notes,
        out,
    )
    rows = [run_rate(args, cfg, out, rate, i, agent) for i, rate in enumerate(args.rates)]
    name = "load_latency_summary_vehicle.csv" if agent else "load_latency_summary.csv"
    _write_summary(out / name, rows)
    args.meta.finish(rates=len(rows))
    print(f"wrote {out}/{name}, rate*/ and meta.json")
    print("Console values are for orientation only — paper numbers come from analysis/.")


if __name__ == "__main__":
    main()
