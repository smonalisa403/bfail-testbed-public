"""E4a — failover storm (docs/METHODOLOGY.md E4(a); DECISIONS.md D7, D12).

For every N in ``storm.n_vehicles`` and ``storm.trials`` trials:
  1. serve    every one of the N vehicles completes a handshake with RSU-A (RSU-A is serving them);
  2. kill     the coordinator sends CTRL_KILL to RSU-A and waits until its port refuses connections,
              then ``settle_ms``;
  3. prepare  every vehicle computes Step-1 for RSU-B (fresh R_J, T1 = now) — untimed. TESTBED
              SIMPLIFICATION (D12): MSG1 is precomputed inside ΔT; detection is measured in E3;
  4. burst    all vehicles are released at one instant t0 (load-host perf_counter_ns) and each
              connects to RSU-B, sends MSG1, receives MSG2, runs Step-5.
A MSG1 that is stale at RSU-B (TimestampError) is a failure; ΔT is never widened (D7).

Load generator (D7): P processes (multiprocessing "spawn"), vehicles assigned round-robin
(vehicle i → process i mod P), each process runs its vehicles as asyncio tasks; layout in meta.json.

Outputs in results/raw/<host>/storm/<UTC>/ (raw ns, one machine's clock per duration):
  storm_vehicles.csv  one row per vehicle per trial: t_conn (connect), t_lat (MSG1 write → SK'),
                      t_conn_lat (connect start → SK'), t_sk_rel (SK' − t0), t_start_rel, outcome
  storm_trials.csv    one row per trial (vehicle side): ok, failures by class, time_to_last_sk
  rsu_B*.csv/.json    RSU-B rows (per worker) incl. t_rx_abs/t_tx_abs/cpu_*; rsu_a_restarts.csv
  storm_joined.csv    vehicle rows + RSU-B timings (join on hs_id)        [local mode / `join`]
  storm_rsu_trials.csv per trial: RSU-B window first rx → last tx, CPU utilisation per worker and
                      total (cores), rsu_a_restart_in_window flag             [local mode / `join`]
  meta.json           bench/sysinfo.py; invalid if the Pi throttled

TESTBED: local credential store (dict) replaces the Hyperledger Fabric lookup.

Subcommands (Phase 2 only needs config changes):
  local     RSUs + vehicles on this machine, then join                       [default, Phase 1]
  split     vehicle host; the RSU host's agent runs `rsus`; join on the Mac   [Pi, D16]
  rsus      RSU-B (long-lived, --workers) + RSU-A (--allow-kill, respawned)   [RSU host]
  vehicles  the trials                                                        [vehicle host]
  join      DIR --rsu-dir DIR: join vehicle rows with RSU-B rows

Usage:
  python bench/storm.py [local] [--n 1 10 50] [--trials 2]
  python bench/storm.py rsus --out DIR ;  python bench/storm.py vehicles ;  python bench/storm.py
  join DIR --rsu-dir DIR
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import secrets
import signal
import socket
import statistics
import subprocess
import sys
import time
from collections import Counter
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

from bfail import messages, params, protocol  # noqa: E402
from bfail.config import DEFAULT_STATE_DIR, Config, load_config  # noqa: E402
from bfail.errors import BFailError, FramingError, RemoteError  # noqa: E402
from net.beacon import get_rsu  # noqa: E402
from net.records import hs_id, write_csv  # noqa: E402
from net.state import count_vehicles, load_vehicles  # noqa: E402
from net.vehicle_client import VehicleClient  # noqa: E402

TESTBED_NOTES = [
    "TESTBED: local credential store (dict) replaces the Hyperledger Fabric lookup.",
    "TESTBED SIMPLIFICATION (D12): each vehicle precomputes MSG1 for RSU-B inside the freshness "
    "window ΔT after RSU-A is gone; failure detection is not part of E4a (measured in E3).",
    "All N vehicles are released at one instant t0 (models parallel real vehicles); each then "
    "opens a TCP connection to RSU-B, sends MSG1 and runs Step-5.",
    "A stale MSG1 (RSU-B TimestampError) is counted as a failure; ΔT is never widened (D7).",
    "Load generator: P processes (multiprocessing spawn), vehicle i -> process i mod P, asyncio "
    "tasks per process (D7). Vehicle durations use the load host's clock only.",
    "TESTBED-ONLY: CTRL_KILL control byte ends RSU-A (os._exit), sent by the coordinator.",
    "TESTBED ASSUMPTION: RSU-B <id, PU_R> from a static beacon list; PU_R authenticity assumed.",
    "TESTBED ASSUMPTION (D4): OBU stores PU_V and sigma_V besides <PID_V, M_V, N_V, O_V>.",
]
LOCAL_NOTE = "Phase 1 local mode: load generator, RSU-A and RSU-B on one host (CPU shared)."

VEHICLE_FIELDS = [
    "n", "trial", "vehicle", "proc", "hs_id", "t1", "outcome", "error", "stale", "t_start_rel",
    "t_conn", "t_lat", "t_conn_lat", "t_sk_rel", "tx_bytes", "rx_bytes",
]  # fmt: skip


# --- load-generator process ----------------------------------------------------------------------


def make_handler(cfg_path: str, state_dir: str, indices: list[int], proc: int) -> _loadgen.Handler:
    """Runs inside a pool process: log in its vehicles once (untimed), then serve commands."""
    cfg = load_config(cfg_path)
    creds = load_vehicles(state_dir, indices)
    clients = {i: VehicleClient(cfg, i, state_dir, creds=creds[i]) for i in indices}
    for c in clients.values():
        c.login()
    beacon_a = get_rsu(cfg, "A", state_dir)
    beacon_b = get_rsu(cfg, "B", state_dir)
    ep_b = cfg.rsu("B")
    timeout = cfg.storm_timeout_s
    prepared: dict[int, tuple[Any, Any, bytes]] = {}

    async def serve(n: int) -> dict[str, Any]:
        async def one(c: VehicleClient) -> str:
            try:
                await asyncio.wait_for(c.handshake("A", beacon=beacon_a), timeout)
                return ""
            except (BFailError, OSError, asyncio.IncompleteReadError, asyncio.TimeoutError) as e:
                return type(e).__name__ + (f":{e.name}" if isinstance(e, RemoteError) else "")

        res = await asyncio.gather(*(one(c) for i, c in clients.items() if i < n))
        return {"ok": sum(r == "" for r in res), "errors": [r for r in res if r]}

    def prepare(n: int) -> dict[str, Any]:
        prepared.clear()
        t0 = time.perf_counter_ns()
        for i, c in clients.items():
            if i >= n:
                continue
            assert c.session is not None
            r_j = secrets.randbelow(params.q - 1) + 1
            t1 = int(time.time())
            msg1, vst = protocol.vehicle_step1(c.session, beacon_b.pu_r_enc, r_j, t1)
            prepared[i] = (msg1, vst, messages.frame(messages.MSG1, messages.encode_msg1(msg1)))
        return {"prepared": len(prepared), "t_prepare": time.perf_counter_ns() - t0}

    async def burst_one(i: int, t0: int) -> dict[str, Any]:
        msg1, vst, out = prepared[i]
        pc = time.perf_counter_ns
        row: dict[str, Any] = {
            "vehicle": i, "proc": proc, "hs_id": hs_id(msg1.m_d), "t1": msg1.t1, "outcome": "ok",
            "error": "", "stale": 0, "t_start_rel": 0, "t_conn": 0, "t_lat": 0, "t_conn_lat": 0,
            "t_sk_rel": 0, "tx_bytes": len(out), "rx_bytes": 0,
        }  # fmt: skip

        async def run() -> None:
            tc = pc()
            row["t_start_rel"] = tc - t0
            reader, writer = await asyncio.open_connection(ep_b.host, ep_b.port)
            ts = pc()
            row["t_conn"] = ts - tc
            try:
                writer.write(out)
                await writer.drain()
                msg_type, body, rx_len = await messages.read_frame(reader)
                row["rx_bytes"] = rx_len
                if msg_type == messages.ERROR:
                    raise RemoteError(messages.decode_error(body))
                if msg_type != messages.MSG2:
                    raise FramingError(f"expected MSG2, got type 0x{msg_type:02x}")
                msg2 = messages.decode_msg2(body)
                protocol.vehicle_step5(vst, msg2, int(time.time()), cfg.delta_t)
                te = pc()
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except ConnectionError:
                    pass
            row.update(t_lat=te - ts, t_conn_lat=te - tc, t_sk_rel=te - t0)

        try:
            await asyncio.wait_for(run(), timeout)
        except RemoteError as e:
            row.update(outcome="error", error=f"remote:{e.name}")
        except BFailError as e:
            row.update(outcome="error", error=f"local:{type(e).__name__}")
        except asyncio.TimeoutError:
            row.update(outcome="error", error="Timeout")
        except (OSError, asyncio.IncompleteReadError) as e:
            row.update(outcome="error", error=f"net:{type(e).__name__}")
        row["stale"] = int(row["error"].endswith("TimestampError"))
        return row

    async def burst(t0: int) -> list[dict[str, Any]]:
        delay = (t0 - time.perf_counter_ns()) / 1e9
        if delay > 0:
            await asyncio.sleep(delay)
        return list(await asyncio.gather(*(burst_one(i, t0) for i in prepared)))

    def handler(cmd: str, arg: Any) -> Any:
        if cmd == "serve":
            return asyncio.run(serve(int(arg)))
        if cmd == "prepare":
            return prepare(int(arg))
        if cmd == "burst":
            return asyncio.run(burst(int(arg)))
        raise ValueError(f"unknown command {cmd!r}")

    return handler


# --- coordinator ---------------------------------------------------------------------------------


def kill_rsu_a(cfg: Config, timeout_s: float = 10.0) -> None:
    """TESTBED-ONLY: send CTRL_KILL to RSU-A and wait until its port refuses connections."""
    ep = cfg.rsu("A")
    with socket.create_connection((ep.host, ep.port), timeout=2) as s:
        s.sendall(bytes([messages.CTRL_KILL]))
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            with socket.create_connection((ep.host, ep.port), timeout=0.5):
                pass
        except OSError:
            return
        if time.monotonic() > deadline:
            raise RuntimeError("RSU-A still accepts connections after CTRL_KILL (no --allow-kill?)")
        time.sleep(0.005)


def layout(max_n: int, procs: int) -> list[list[int]]:
    """Round-robin assignment: vehicle i -> process i mod P."""
    return [[i for i in range(max_n) if i % procs == p] for p in range(procs)]


def run_trial(
    pool: _loadgen.Pool, cfg: Config, n: int, trial: int
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    ep_a = cfg.rsu("A")
    wait_port(ep_a.host, ep_a.port, timeout_s=cfg.storm_rsu_a_restart_ms / 1000.0 + 15.0)
    served = pool.command("serve", n)
    serve_ok = sum(s["ok"] for s in served)
    serve_err = Counter(e for s in served for e in s["errors"])
    kill_rsu_a(cfg)
    time.sleep(cfg.storm_settle_ms / 1000.0)
    prep = pool.command("prepare", n)
    t0 = time.perf_counter_ns() + cfg.storm_release_ms * 1_000_000
    rows = [r for part in pool.command("burst", t0) for r in part]
    for r in rows:
        r["n"], r["trial"] = n, trial
    ok = [r for r in rows if r["outcome"] == "ok"]
    errs = Counter(r["error"] for r in rows if r["outcome"] != "ok")
    summ: dict[str, Any] = {
        "n": n,
        "trial": trial,
        "serve_ok": serve_ok,
        "serve_errors": json.dumps(dict(serve_err)),
        "vehicles": len(rows),
        "ok": len(ok),
        "failed": len(rows) - len(ok),
        "stale": sum(r["stale"] for r in rows),
        "errors": json.dumps(dict(errs)),
        "all_ok": int(len(ok) == n),
        # time until the last vehicle holds SK' (over successful vehicles; see all_ok)
        "time_to_last_sk": max(r["t_sk_rel"] for r in ok) if ok else 0,
        "t_prepare_max": max(p["t_prepare"] for p in prep),
        "release_ms": cfg.storm_release_ms,
    }
    return rows, summ


def cmd_vehicles(args: argparse.Namespace) -> Path:
    cfg = load_config(args.config)
    n_list = args.n or cfg.storm_n
    trials = args.trials if args.trials is not None else cfg.storm_trials
    max_n = max(n_list)
    registered = count_vehicles(args.state)
    if registered < max_n:
        raise SystemExit(
            f"storm needs >= {max_n} registered vehicles, {args.state} has {registered}. Run:\n"
            f"  python -m net.ra_setup --k {max_n} --force"
            + (f" --state {args.state}" if Path(args.state) != DEFAULT_STATE_DIR else "")
        )
    procs = min(args.procs or cfg.load_processes("storm") or _harness.cores(), max_n)
    lay = layout(max_n, procs)
    out = _harness.out_dir("storm", args.out)
    notes = TESTBED_NOTES + ([LOCAL_NOTE] if args.local else [])
    ep_a, ep_b = cfg.rsu("A"), cfg.rsu("B")
    meta = sysinfo.Meta(
        "E4a storm",
        cfg,
        {
            "n_vehicles": n_list,
            "trials_per_n": trials,
            "registered_vehicles": registered,
            "load_generator": {
                "processes": procs,
                "start_method": _loadgen.START_METHOD,
                "assignment": "vehicle i -> process i mod P; asyncio tasks per process",
                "vehicles_per_process": [len(x) for x in lay],
                "host_cores": _harness.cores(),
            },
            "rsu_a": f"{ep_a.host}:{ep_a.port}",
            "rsu_b": f"{ep_b.host}:{ep_b.port}",
            "rsu_b_workers": cfg.storm_rsu_b_workers,
            "delta_t_seconds": cfg.delta_t,
            "settle_ms": cfg.storm_settle_ms,
            "release_ms": cfg.storm_release_ms,
            "vehicle_timeout_s": cfg.storm_timeout_s,
            "rsu_a_restart_ms": cfg.storm_rsu_a_restart_ms,
            "listen_backlog_requested": 1024,
            "somaxconn_load_host": _harness.somaxconn(),
            "login": "each vehicle logs in once when its process starts (untimed)",
            "connection": "fresh TCP connection to RSU-B inside the burst (t_conn)",
            "run_definition": "one run = all trials of one N (snapshot before/after)",
        },
        notes,
        out,
    )
    cfg_path = str(cfg.path)
    state = str(Path(args.state).resolve())
    pool_args = [(cfg_path, state, lay[p], p) for p in range(procs)]
    vpath, tpath = out / "storm_vehicles.csv", out / "storm_trials.csv"
    summaries: list[dict[str, Any]] = []
    with _loadgen.Pool(make_handler, pool_args) as pool, vpath.open("w", newline="") as vf:
        vw = csv.DictWriter(vf, fieldnames=VEHICLE_FIELDS)
        vw.writeheader()
        for run, n in enumerate(n_list, start=1):
            before = sysinfo.snapshot()
            n_sum = []
            for t in range(trials):
                rows, summ = run_trial(pool, cfg, n, t)
                vw.writerows(rows)
                vf.flush()
                n_sum.append(summ)
                if not args.quiet:
                    print(
                        f"N={n:4d} trial {t + 1}/{trials}: {summ['ok']}/{n} ok "
                        f"(stale {summ['stale']}, serve {summ['serve_ok']}/{n})  "
                        f"time to last SK' {summ['time_to_last_sk'] / 1e6:8.2f} ms",
                        flush=True,
                    )
            meta.add_run(run, before, sysinfo.snapshot(), n=n, trials=trials)
            summaries += n_sum
    write_csv(tpath, summaries)
    meta.finish(
        trials_total=len(summaries),
        trials_all_ok=sum(s["all_ok"] for s in summaries),
        vehicle_failures=sum(s["failed"] for s in summaries),
    )
    print(f"wrote {vpath.name}, {tpath.name}, meta.json to {out}")
    return out


# --- RSU host ------------------------------------------------------------------------------------


def _rsu_cmd(rsu: str, args: argparse.Namespace, extra: list[str]) -> list[str]:
    cmd = [sys.executable, "-m", "net.rsu_server", "--rsu", rsu, "--state", str(args.state)]
    if args.config:
        cmd += ["--config", str(args.config)]
    return cmd + extra


def cmd_rsus(args: argparse.Namespace) -> None:
    """RSU-B long-lived (``storm.rsu_b_workers``, CSV in --out); RSU-A (--allow-kill) restarted
    ``storm.rsu_a_restart_ms`` after it exits; every RSU-A start is logged in rsu_a_restarts.csv
    (perf_counter_ns on this host) so the join can flag a restart inside a storm window."""

    def _term(signum: int, frame: Any) -> None:
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _term)
    cfg = load_config(args.config)
    out = _harness.out_dir("storm", args.out)
    delay_s = cfg.storm_rsu_a_restart_ms / 1000.0
    log = open(args.log or out / "rsus.log", "a")  # noqa: SIM115
    w = cfg.storm_rsu_b_workers
    b = subprocess.Popen(
        _rsu_cmd("B", args, ["--workers", str(w), "--csv", str(out / "rsu_B.csv")]),
        env=child_env(), stdout=log, stderr=subprocess.STDOUT,
    )  # fmt: skip
    rpath = out / "rsu_a_restarts.csv"
    rf = rpath.open("w", newline="")
    rw = csv.writer(rf)
    rw.writerow(["incarnation", "t_start_abs"])

    def start_a(k: int) -> subprocess.Popen[bytes]:
        rw.writerow([k, time.perf_counter_ns()])
        rf.flush()
        return subprocess.Popen(
            _rsu_cmd("A", args, ["--allow-kill"]),
            env=child_env(extra_drop=("BFAIL_TEST_SK_FILE",)), stdout=log, stderr=subprocess.STDOUT,
        )  # fmt: skip

    k = 0
    a = start_a(k)
    exited: float | None = None
    try:
        while True:
            if b.poll() is not None:
                raise SystemExit(f"RSU-B exited unexpectedly (code {b.returncode})")
            if exited is None and a.poll() is not None:
                exited = time.monotonic()
            if exited is not None and time.monotonic() - exited >= delay_s:
                k += 1
                exited = None
                a = start_a(k)
            time.sleep(0.002)
    except KeyboardInterrupt:
        pass
    finally:
        for p in (a, b):
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
        for p in (a, b):
            try:
                p.wait(timeout=30)
            except subprocess.TimeoutExpired:
                p.kill()
        rf.close()
        log.close()


# --- join ----------------------------------------------------------------------------------------

RSU_JOIN_COLS = ["worker", "outcome", "error", "t_step2", "t_lookup", "t_step3", "t_step4"]


def _read(path: Path) -> list[dict[str, str]]:
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def join(out: Path, rsu_dir: Path) -> dict[str, Any]:
    """Join storm_vehicles.csv with RSU-B rows on hs_id; per-trial RSU-B window and CPU."""
    rsu_rows = _loadgen.read_rsu_rows(_loadgen.rsu_csv_files(rsu_dir, "B"))
    by_id = {r["hs_id"]: r for r in rsu_rows if r.get("hs_id")}
    rp = rsu_dir / "rsu_a_restarts.csv"
    restarts = [int(r["t_start_abs"]) for r in _read(rp)] if rp.exists() else []
    vrows = _read(out / "storm_vehicles.csv")
    joined, unmatched = [], 0
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for v in vrows:
        s = by_id.get(v["hs_id"])
        if s is None:
            unmatched += 1
        row: dict[str, Any] = dict(v)
        for c in RSU_JOIN_COLS:
            row[f"rsu_{c}"] = "" if s is None else s[c]
        row["rsu_t_proc"] = "" if s is None or not s["t_tx_abs"] else s["t_tx_abs"] - s["t_rx_abs"]
        joined.append(row)
        if s is not None:
            groups.setdefault((v["n"], v["trial"]), []).append(s)
    write_csv(out / "storm_joined.csv", joined)
    per_trial = []
    for (n, trial), rows in groups.items():
        cw = _loadgen.cpu_window(rows)
        lo = min(r["t_rx_abs"] for r in rows)
        hi = max(r["t_tx_abs"] for r in rows)
        per_trial.append(
            {"n": n, "trial": trial, **cw,
             "rsu_a_restart_in_window": int(any(lo <= t <= hi for t in restarts))}
        )  # fmt: skip
    write_csv(out / "storm_rsu_trials.csv", per_trial)
    stats = {
        "rsu_dir": str(rsu_dir),
        "rsu_rows": len(rsu_rows),
        "vehicle_rows": len(vrows),
        "vehicle_rows_unmatched": unmatched,
        "trials_with_rsu_a_restart_in_window": sum(t["rsu_a_restart_in_window"] for t in per_trial),
        "cpu_definition": "RSU-B Δprocess_time_ns / Δperf_counter_ns from the trial's first MSG1 "
        "received to its last reply written; cpu_cores = sum over workers",
    }
    mp = out / "meta.json"
    if mp.exists():
        meta = json.loads(mp.read_text())
        meta["join"] = stats
        mp.write_text(json.dumps(meta, indent=1, default=str))
    return stats


def summary(out: Path) -> None:
    print("\nConsole summary (orientation only — paper numbers come from analysis/):")
    trials = _read(out / "storm_trials.csv")
    vrows = _read(out / "storm_vehicles.csv")
    rp = out / "storm_rsu_trials.csv"
    rsu = _read(rp) if rp.exists() else []
    print(
        f"{'N':>5} {'trials':>6} {'ok/total':>11} {'stale':>5} {'med last-SK ms':>15} "
        f"{'med t_lat ms':>13} {'p95 t_lat ms':>13} {'med RSU-B cores':>16}"
    )
    for n in dict.fromkeys(t["n"] for t in trials):
        tt = [t for t in trials if t["n"] == n]
        vv = [v for v in vrows if v["n"] == n]
        lat = sorted(int(v["t_lat"]) for v in vv if v["outcome"] == "ok")
        p95 = lat[min(len(lat) - 1, int(0.95 * len(lat)))] / 1e6 if lat else float("nan")
        ok = sum(int(t["ok"]) for t in tt)
        tot = sum(int(t["vehicles"]) for t in tt)
        stale = sum(int(t["stale"]) for t in tt)
        last = statistics.median(int(t["time_to_last_sk"]) for t in tt) / 1e6
        mlat = statistics.median(lat) / 1e6 if lat else float("nan")
        cores = [float(r["cpu_cores"]) for r in rsu if r["n"] == n and r.get("cpu_cores")]
        mc = f"{statistics.median(cores):.3f}" if cores else "-"
        print(
            f"{n:>5} {len(tt):>6} {ok:>5}/{tot:<5} {stale:>5} {last:>15.2f} {mlat:>13.3f} "
            f"{p95:>13.3f} {mc:>16}"
        )


SPLIT_NOTE = (
    "Phase 2 split mode (D16): load generator on the vehicle host; RSU-A (respawned) and RSU-B on "
    "the RSU host, started by its agent; RSU-B rows joined on hs_id after the USB transfer."
)


def cmd_split(args: argparse.Namespace) -> None:
    """Phase 2 vehicle host (D16): the RSU host's agent runs `rsus`; join later on the Mac."""
    import _agent

    cfg = load_config(args.config)
    out = _harness.out_dir("storm", args.out)
    args.out = str(out)
    TESTBED_NOTES.append(SPLIT_NOTE)
    with _agent.split_session(cfg, args.state, "storm", out) as ag:
        h = ag.start("storm_rsus")
        try:
            cmd_vehicles(args)
        finally:
            ag.stop(h)
    print(f"\nRSU-B rows are on the RSU host. After the USB transfer, on the Mac:\n"
          f"  python bench/split_join.py results/raw/<pi-host>/storm/{out.name}")  # fmt: skip


def cmd_local(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    out = _harness.out_dir("storm", args.out)
    args.out = str(out)
    args.local = True
    cmd = [sys.executable, str(Path(__file__).resolve()), "rsus", "--state", str(args.state)]
    cmd += ["--out", str(out)]
    if args.config:
        cmd += ["--config", str(args.config)]
    rsus = subprocess.Popen(cmd, env=child_env())
    try:
        for name in ("A", "B"):
            ep = cfg.rsu(name)
            wait_port(ep.host, ep.port)
        cmd_vehicles(args)
    finally:
        rsus.send_signal(signal.SIGTERM)
        try:
            rsus.wait(timeout=60)
        except subprocess.TimeoutExpired:
            rsus.kill()
    stats = join(out, out)
    print(f"join: {json.dumps(stats)}")
    summary(out)
    for n in TESTBED_NOTES + [LOCAL_NOTE]:
        print(n)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument(
        "mode", nargs="?", default="local", choices=["local", "split", "rsus", "vehicles", "join"]
    )
    ap.add_argument("dir", nargs="?", default=None, help="join: the vehicles results folder")
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument("--state", default=str(DEFAULT_STATE_DIR))
    ap.add_argument("--n", type=int, nargs="+", default=None, help="default: storm.n_vehicles")
    ap.add_argument("--trials", type=int, default=None, help="default: storm.trials")
    ap.add_argument("--procs", type=int, default=None, help="default: storm.load_processes")
    ap.add_argument("--out", default=None, help="output folder (default results/raw/...)")
    ap.add_argument("--log", default=None, help="rsus: RSU stdout/stderr (default OUT/rsus.log)")
    ap.add_argument("--rsu-dir", default=None, help="join: folder with rsu_B*.csv")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args(argv)
    args.local = False
    if args.mode == "rsus":
        cmd_rsus(args)
    elif args.mode == "split":
        cmd_split(args)
    elif args.mode == "vehicles":
        cmd_vehicles(args)
    elif args.mode == "join":
        if not args.dir or not args.rsu_dir:
            ap.error("join needs DIR and --rsu-dir")
        print(json.dumps(join(Path(args.dir), Path(args.rsu_dir))))
        summary(Path(args.dir))
    else:
        cmd_local(args)


if __name__ == "__main__":
    main()
