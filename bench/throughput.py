"""E4c — RSU throughput vs worker processes (docs/METHODOLOGY.md E4(c); DECISIONS.md D11).

For each W in ``throughput.workers`` (auto = 1, 2, 4, … ≤ cores, plus cores) and each of
``throughput.runs`` runs: start ``net.rsu_server --rsu A --workers W`` (one shared listening socket,
D11), then a load-generator pool of P processes runs W × ``concurrency_per_worker`` concurrent
clients (asyncio tasks). Every client loops complete failover authentications (fresh TCP
connection, Step-1, MSG1 → MSG2, Step-5, SK') for ``warmup_s + duration_s`` seconds.
Only handshakes whose SK' is established inside the measured window
[t_begin + warmup_s, t_begin + warmup_s + duration_s] (load-host perf_counter_ns) are counted.

Per (W, run) in throughput_summary.csv: authentications/s (= ok in window / duration_s), p50/p95 of
t_lat (connect start → SK'), failures in window, RSU rows and CPU utilisation per worker over the
window (RSU clock), total RSU cores busy, load-generator CPU utilisation, and ``saturated`` = every
worker ≥ 0.90 CPU. An unsaturated point is flagged, never dropped.

Outputs in results/raw/<host>/throughput/<UTC>/: tp_W<w>_run<r>.csv (one row per handshake),
W<w>_run<r>/rsu_A_w<i>.csv/.json (RSU worker rows/summaries), throughput_summary.csv, meta.json.

TESTBED: local credential store (dict) replaces the Hyperledger Fabric lookup. In Phase 1 local
mode the load generator and the RSU workers share this host's CPU (stated in meta.json).

Usage:
  python bench/throughput.py [--workers 1 2] [--runs 1] [--warmup-s 1] [--duration-s 3]
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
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
from _harness import child_env, wait_port  # noqa: E402

from bfail.config import DEFAULT_STATE_DIR, Config, load_config  # noqa: E402
from bfail.errors import BFailError, RemoteError  # noqa: E402
from net.beacon import get_rsu  # noqa: E402
from net.persistent import ConnPool  # noqa: E402
from net.state import load_vehicles  # noqa: E402
from net.vehicle_client import VehicleClient  # noqa: E402

TESTBED_NOTES = [
    "TESTBED: local credential store (dict) replaces the Hyperledger Fabric lookup.",
    "RSU workers share ONE listening socket passed to each worker process (D11).",
    "Every client performs complete authentications (Step-1, MSG1/MSG2, Step-5) on a persistent "
    "TCP connection (D15: load_handshakes_per_connection handshakes, then reconnect); simulated "
    "vehicles reuse the registered credentials round-robin.",
    "Counted: handshakes whose SK' is established inside the measured window (load-host clock).",
    "saturated = every RSU worker >= 0.90 CPU utilisation over the window (RSU clock).",
    "TESTBED ASSUMPTION (D4): OBU stores PU_V and sigma_V; PU_R from the static beacon list.",
]
LOCAL_NOTE = "Phase 1 local mode: load generator and RSU workers share this host's CPU."
SAT_THRESHOLD = 0.90
ROW_FIELDS = ["proc", "client", "vehicle", "t_start_abs", "t_done_abs", "t_lat", "t_total",
              "outcome", "error", "conn", "conn_seq", "t_connect"]  # fmt: skip
SPLIT_NOTE = (
    "Phase 2 split mode (D16): load generator on the vehicle host, RSU-A workers on the RSU host "
    "(started per point by its agent). RSU CPU over the measured window on the RSU host's clock: "
    "the window is marked by the agent on receipt (error = one-way network latency)."
)


# --- load-generator process ----------------------------------------------------------------------


def make_handler(cfg_path: str, state_dir: str, proc: int) -> _loadgen.Handler:
    cfg = load_config(cfg_path)
    creds = load_vehicles(state_dir)
    beacon = get_rsu(cfg, "A", state_dir)
    ep = cfg.rsu("A")
    per_conn = cfg.load_handshakes_per_connection
    nveh = len(creds)

    async def run_load(n_clients: int, t_begin: int, t_end: int) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []

        async def client(k: int) -> None:
            """D15: each client keeps ONE persistent connection (reopened after ``per_conn``
            handshakes or an error); t_lat includes the connect only when it was (re)opened."""
            v = (proc * 1009 + k) % nveh
            c = VehicleClient(cfg, v, state_dir, creds=creds[v])
            c.login()
            pool = ConnPool(ep.host, ep.port, per_conn)
            delay = (t_begin - time.perf_counter_ns()) / 1e9
            if delay > 0:
                await asyncio.sleep(delay)
            pc = time.perf_counter_ns
            while pc() < t_end:
                ts = pc()
                rec: dict[str, Any] = {}
                outcome, err = "ok", ""
                conn = None
                cinfo = (-1, -1, 0)
                try:
                    conn = await pool.acquire()
                    cinfo = (conn.id, conn.used, conn.t_connect if conn.fresh else 0)
                    _sk, rec = await c.handshake_on(conn.reader, conn.writer, "A", beacon)
                except RemoteError as e:
                    outcome, err = "error", f"remote:{e.name}"
                except BFailError as e:
                    outcome, err = "error", f"local:{type(e).__name__}"
                except (OSError, asyncio.IncompleteReadError) as e:
                    outcome, err = "error", f"net:{type(e).__name__}"
                finally:
                    if conn is not None:
                        await pool.release(conn, outcome == "ok")
                te = pc()
                rows.append(
                    {"proc": proc, "client": k, "vehicle": v, "t_start_abs": ts, "t_done_abs": te,
                     "t_lat": te - ts, "t_total": rec.get("t_total", 0), "outcome": outcome,
                     "error": err, "conn": cinfo[0], "conn_seq": cinfo[1], "t_connect": cinfo[2]}
                )  # fmt: skip
                if outcome != "ok" and err.startswith("net:"):
                    await asyncio.sleep(0.01)
            await pool.close_all()

        await asyncio.gather(*(client(k) for k in range(n_clients)))
        return rows

    def handler(cmd: str, arg: Any) -> Any:
        if cmd != "load":
            raise ValueError(f"unknown command {cmd!r}")
        if arg["clients"] == 0:
            return {"rows": [], "cpu_ns": 0, "wall_ns": 0}
        c0, w0 = time.process_time_ns(), time.perf_counter_ns()
        rows = asyncio.run(run_load(arg["clients"], arg["t_begin"], arg["t_end"]))
        return {
            "rows": rows,
            "cpu_ns": time.process_time_ns() - c0,
            "wall_ns": time.perf_counter_ns() - w0,
        }

    return handler


def split(total: int, parts: int) -> list[int]:
    return [total // parts + (1 if i < total % parts else 0) for i in range(parts)]


# --- one (W, run) --------------------------------------------------------------------------------


def window_rows(rows: list[dict[str, Any]], lo: int, hi: int) -> list[dict[str, Any]]:
    """Handshakes that ended (SK' or failure) inside [lo, hi] on the load-host clock."""
    return [r for r in rows if lo <= r["t_done_abs"] <= hi]


def pct(sorted_vals: list[int], q: float) -> float:
    """Nearest-rank percentile (console/summary orientation; analysis/ recomputes from raw)."""
    if not sorted_vals:
        return float("nan")
    k = max(0, min(len(sorted_vals) - 1, int(round(q * len(sorted_vals) + 0.5)) - 1))
    return float(sorted_vals[k])


def summarise(
    w: int, run: int, rows: list[dict[str, Any]], lo: int, hi: int, duration_s: float,
    rsu_rows: list[dict[str, Any]] | None, load_cpu: dict[str, int],
) -> dict[str, Any]:  # fmt: skip
    win = window_rows(rows, lo, hi)
    ok = sorted(r["t_lat"] for r in win if r["outcome"] == "ok")
    s: dict[str, Any] = {
        "workers": w,
        "run": run,
        "duration_s": duration_s,
        "ok_in_window": len(ok),
        "failed_in_window": len(win) - len(ok),
        "auth_per_s": round(len(ok) / duration_s, 3),
        "p50_t_lat_ns": pct(ok, 0.50),
        "p95_t_lat_ns": pct(ok, 0.95),
        "load_procs": load_cpu["procs"],
        "load_cpu_util": round(load_cpu["cpu_ns"] / load_cpu["wall_ns"], 4)
        if load_cpu["wall_ns"]
        else None,
    }
    if rsu_rows is not None:
        # RSU rows whose reply was written inside the window. Local mode: one perf_counter clock;
        # split mode: the join uses the window the agent marked on the RSU host's clock.
        rsu_part(s, w, rsu_rows, lo, hi)
    return s


def rsu_part(s: dict[str, Any], w: int, rsu_rows: list[dict[str, Any]], lo: int, hi: int) -> None:
    """RSU CPU per worker / total over rows with t_tx_abs in [lo, hi] (RSU clock) + saturated."""
    cw = _loadgen.cpu_window([r for r in rsu_rows if lo <= r["t_tx_abs"] <= hi])
    s.update({k: v for k, v in cw.items()})
    utils = [cw.get(f"util_w{i}") for i in range(w)]
    s["saturated"] = int(all(u is not None and u >= SAT_THRESHOLD for u in utils))


def start_rsu(args: argparse.Namespace, w: int, d: Path) -> subprocess.Popen[bytes]:
    d.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, "-m", "net.rsu_server", "--rsu", "A", "--state", str(args.state),
           "--workers", str(w), "--csv", str(d / "rsu_A.csv")]  # fmt: skip
    if args.config:
        cmd += ["--config", str(args.config)]
    log = (d / "rsu.log").open("a")
    return subprocess.Popen(cmd, env=child_env(), stdout=log, stderr=subprocess.STDOUT)


def wait_workers_ready(d: Path, w: int, timeout_s: float = 30.0) -> None:
    """Each worker writes its summary JSON once it listens; wait for all W."""
    deadline = time.monotonic() + timeout_s
    names = [d / ("rsu_A.json" if w == 1 else f"rsu_A_w{i}.json") for i in range(w)]
    while not all(p.exists() for p in names):
        if time.monotonic() > deadline:
            raise TimeoutError(f"RSU workers not ready in {d}")
        time.sleep(0.05)


def stop(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=60)
    except subprocess.TimeoutExpired:
        proc.kill()


def run_point(
    pool: _loadgen.Pool, args: argparse.Namespace, cfg: Config, w: int, run: int, out: Path,
    procs: int, cpw: int, local: bool, agent: Any = None,
) -> dict[str, Any]:  # fmt: skip
    d = out / f"W{w}_run{run}"
    rsu = start_rsu(args, w, d) if local else None
    handle = agent.start("rsu", rsu="A", workers=w, sub=d.name) if agent is not None else None
    try:
        if rsu is not None:
            ep = cfg.rsu("A")
            wait_port(ep.host, ep.port)
            wait_workers_ready(d, w)
        per_proc = split(w * cpw, procs)
        t_begin = time.perf_counter_ns() + 500_000_000
        lo = t_begin + int(args.warmup_s * 1e9)
        hi = lo + int(args.duration_s * 1e9)
        if agent is not None:  # D16: same window on the RSU host's clock (marked on receipt)
            agent.mark(d.name, delay_ns=lo - time.perf_counter_ns(), duration_ns=hi - lo)
        res = pool.command(
            "load", per_proc=[{"clients": c, "t_begin": t_begin, "t_end": hi} for c in per_proc]
        )
    finally:
        if rsu is not None:
            stop(rsu)
        if handle is not None:
            agent.stop(handle)
    rows = [r for x in res for r in x["rows"]]
    path = out / f"tp_W{w}_run{run}.csv"
    with path.open("w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=ROW_FIELDS)
        wr.writeheader()
        wr.writerows(rows)
    active = [x for x in res if x["wall_ns"]]
    load_cpu = {
        "procs": len(active),
        "cpu_ns": sum(x["cpu_ns"] for x in active),
        "wall_ns": sum(x["wall_ns"] for x in active),
    }
    rsu_rows = _loadgen.read_rsu_rows(_loadgen.rsu_csv_files(d, "A")) if local else None
    s = summarise(w, run, rows, lo, hi, args.duration_s, rsu_rows, load_cpu)
    s["clients"] = w * cpw
    s["clients_per_proc"] = json.dumps(per_proc)
    s["file"] = path.name
    return s


def cmd_run(args: argparse.Namespace, local: bool, agent: Any = None) -> None:
    cfg = load_config(args.config)
    tp = cfg.throughput
    ncores = _harness.cores()
    # split: worker counts follow the RSU host's cores (reported by its agent), not this host's
    rsu_cores = int(sysinfo.SESSION.get("rsu_host_cores") or ncores) if agent else ncores
    workers = args.workers or cfg.throughput_workers(rsu_cores)
    runs = args.runs if args.runs is not None else int(tp.get("runs", 5))
    args.warmup_s = args.warmup_s if args.warmup_s is not None else float(tp.get("warmup_s", 5))
    args.duration_s = (
        args.duration_s if args.duration_s is not None else float(tp.get("duration_s", 30))
    )
    cpw = args.concurrency or int(tp.get("concurrency_per_worker", 8))
    procs = args.procs or cfg.load_processes("throughput") or ncores
    out = _harness.out_dir("throughput", args.out)
    notes = TESTBED_NOTES + ([LOCAL_NOTE] if local else []) + ([SPLIT_NOTE] if agent else [])
    ep = cfg.rsu("A")
    meta = sysinfo.Meta(
        "E4c throughput",
        cfg,
        {
            "workers": workers,
            "runs": runs,
            "warmup_s": args.warmup_s,
            "duration_s": args.duration_s,
            "concurrency_per_worker": cpw,
            "load_generator": {
                "processes": procs,
                "start_method": _loadgen.START_METHOD,
                "clients": "workers x concurrency_per_worker, split evenly over processes",
                "host_cores": ncores,
            },
            "rsu_host_cores": rsu_cores,
            "rsu": f"RSU-A {ep.host}:{ep.port}",
            "listen": "shared (D11)",
            "listen_backlog_requested": 1024,
            "somaxconn": _harness.somaxconn(),
            "saturation_threshold": SAT_THRESHOLD,
            "latency": "t_lat = handshake start -> SK' (vehicle clock); includes the TCP "
            "connect only for the handshake that (re)opened the connection (t_connect > 0)",
            "connections": {
                "load": "persistent TCP connection per client (D15)",
                "load_handshakes_per_connection": cfg.load_handshakes_per_connection,
            },
            "run_definition": "one run = one (W, run) point (snapshot before/after)",
        },
        notes,
        out,
    )
    cfg_path = str(cfg.path)
    state = str(Path(args.state).resolve())
    summaries: list[dict[str, Any]] = []
    k = 0
    with _loadgen.Pool(make_handler, [(cfg_path, state, p) for p in range(procs)]) as pool:
        for w in workers:
            for r in range(1, runs + 1):
                k += 1
                before = sysinfo.snapshot()
                s = run_point(pool, args, cfg, w, r, out, procs, cpw, local, agent)
                meta.add_run(k, before, sysinfo.snapshot(), workers=w, file=s["file"])
                summaries.append(s)
                sat = {1: "yes", 0: "NO"}.get(s.get("saturated", -1), "?")
                print(
                    f"W={w:2d} run {r}/{runs}: {s['auth_per_s']:9.1f} auth/s  "
                    f"p50 {s['p50_t_lat_ns'] / 1e6:7.2f} ms  "
                    f"p95 {s['p95_t_lat_ns'] / 1e6:7.2f} ms  "
                    f"fail {s['failed_in_window']}  RSU cores {s.get('cpu_cores', '-')}  "
                    f"per-worker rows "
                    f"{[s.get(f'rows_w{i}', 0) for i in range(w)]}  saturated {sat}  "
                    f"load CPU {s['load_cpu_util']}",
                    flush=True,
                )
    # split: the RSU columns come from the join on the Mac (bench/split_join.py), which writes
    # throughput_summary.csv; the vehicle-side summary alone is throughput_summary_vehicle.csv
    name = "throughput_summary_vehicle.csv" if agent is not None else "throughput_summary.csv"
    _write_rows(out / name, summaries)
    meta.finish(
        points=len(summaries),
        unsaturated_points=[
            {"workers": s["workers"], "run": s["run"]} for s in summaries if not s.get("saturated")
        ]
        if agent is None
        else "split mode: RSU CPU / saturation computed by the join on the RSU host",
    )
    print("(console values: orientation only — paper numbers come from analysis/)")
    if summaries:
        for w in workers:
            v = [s["auth_per_s"] for s in summaries if s["workers"] == w]
            print(f"  W={w}: median {statistics.median(v):.1f} auth/s over {len(v)} run(s)")
    print(f"wrote {out}")
    for n in notes:
        print(n)


def _write_rows(path: Path, rows: list[dict[str, Any]]) -> None:
    fields: list[str] = []
    for s in rows:
        fields += [k for k in s if k not in fields]
    with path.open("w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=fields)
        wr.writeheader()
        wr.writerows(rows)


def join(out: Path, rsu_dir: Path) -> dict[str, Any]:
    """Split mode (D16): add RSU CPU / saturation per (W, run) from the RSU host's rows over the
    window the agent marked on its own clock -> throughput_summary.csv."""
    with (out / "throughput_summary_vehicle.csv").open(newline="") as f:
        rows: list[dict[str, Any]] = list(csv.DictReader(f))
    marks = {m["name"]: m for m in json.loads((rsu_dir / "marks.json").read_text())}
    missing = []
    for s in rows:
        name = f"W{s['workers']}_run{s['run']}"
        m = marks.get(name)
        files = _loadgen.rsu_csv_files(rsu_dir / name, "A")
        if m is None or not files:
            missing.append(name)
            continue
        rsu_part(s, int(s["workers"]), _loadgen.read_rsu_rows(files), m["lo_ns"], m["hi_ns"])
    _write_rows(out / "throughput_summary.csv", rows)
    stats = {"rsu_dir": str(rsu_dir), "points": len(rows), "points_without_rsu_rows": missing,
             "rsu_window": "marked by the RSU-host agent on receipt (D16)"}  # fmt: skip
    mp = out / "meta.json"
    if mp.exists():
        meta = json.loads(mp.read_text())
        meta["join"] = stats
        mp.write_text(json.dumps(meta, indent=1, default=str))
    return stats


def cmd_split(args: argparse.Namespace) -> None:
    import _agent

    cfg = load_config(args.config)
    out = _harness.out_dir("throughput", args.out)
    args.out = str(out)
    with _agent.split_session(cfg, args.state, "throughput", out) as ag:
        cmd_run(args, local=False, agent=ag)
    print(f"\nRSU rows are on the RSU host. After the USB transfer, on the Mac:\n"
          f"  python bench/split_join.py results/raw/<pi-host>/throughput/{out.name}")  # fmt: skip


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument(
        "mode", nargs="?", default="local", choices=["local", "split", "load"],
        help="local: start RSU-A per point here; split: Phase 2 vehicle host, RSU-A workers "
        "started per point by the RSU host's agent (D16); load: only the load (RSU-A run "
        "separately; RSU CPU not in the summary)",
    )  # fmt: skip
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument("--state", default=str(DEFAULT_STATE_DIR))
    ap.add_argument("--workers", type=int, nargs="+", default=None, help="default: config/auto")
    ap.add_argument("--runs", type=int, default=None, help="default: throughput.runs")
    ap.add_argument("--warmup-s", type=float, default=None, help="default: throughput.warmup_s")
    ap.add_argument("--duration-s", type=float, default=None, help="default: throughput.duration_s")
    ap.add_argument("--concurrency", type=int, default=None, help="clients per worker")
    ap.add_argument("--procs", type=int, default=None, help="load processes (default: cores)")
    ap.add_argument("--out", default=None, help="output folder (default results/raw/...)")
    args = ap.parse_args(argv)
    if args.mode == "split":
        cmd_split(args)
    else:
        cmd_run(args, local=args.mode == "local")


if __name__ == "__main__":
    main()
