"""E3 — end-to-end failover benchmark (docs/METHODOLOGY.md, DECISIONS.md D6).

Sweeps every (detect_on_close × hb_interval_ms × hb_miss_count) combination from
``config/testbed.yaml`` (section ``failover``): ``trials_silent`` trials per combination with
detect_on_close=false and ``trials_close`` with true.
detect_on_close=false (silent failure,
e.g. power loss: only missed heartbeats count) is the MAIN scenario; true (a closed TCP connection
also declares failure) is the best case.

D14: the sweep is repeated for RSU-B background load 0/s and ``failover.rsu_b_warm_rate`` auth/s:
a separate ``bgload`` process runs normal failover authentications against RSU-B from other
registered vehicles (Poisson arrivals) during that block of trials. Conditions are labelled by the
actual rate ("RSU-B load X/s"), never "warm"/"cold" (E4d decides which rate is warm).

Subcommands (Phase 2 only needs config changes):
  rsus     run RSU-B (long-lived, --csv) and RSU-A with --allow-kill in a respawn loop [RSU host]
  vehicle  run the trials (+ bgload subprocess per loaded block) and write results [vehicle host]
  local    both on this machine (Phase 1, loopback), then join                      [default]
  split    Phase 2 vehicle host: drives the RSU host's agent (bench/rsu_agent.py), which runs
           `rsus`; join on the Mac after the USB transfer (bench/split_join.py)      [Pi, D16]
  bgload   background load generator against RSU-B (``vehicle``) or RSU-A (E4d, --bg-rsu A)
  join     DIR --rsu-csv PATH: join failover.csv with RSU-B's rows -> failover_joined.csv

Output: results/raw/<host>/failover/<UTC>/failover.csv (raw ns, one row per trial, incl. the
vehicle split of the RSU-B handshake), rsu_B.csv (RSU-B per-step rows, D14), failover_joined.csv,
bgload_rate<R>.csv (background rows) + meta.json (bench/sysinfo.py; invalid if the Pi throttled).
Console medians are for orientation only — paper numbers come from analysis/.

TESTBED: local credential store replaces the blockchain lookup. Heartbeat, CTRL_KILL and the static
beacon list are testbed additions, not part of the paper's protocol. OBU stores PU_V/σ_V (D4).

Usage:
  python bench/failover.py [local] [--trials 5] [--detect-on-close true|false] [--login-on-failover]
  python bench/failover.py rsus     [--config ...] [--state ...] [--rsu-b-csv PATH]
  python bench/failover.py vehicle  [--trials ...] [--config ...] [--state ...]
  python bench/failover.py join DIR --rsu-csv PATH
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import random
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
import sysinfo  # noqa: E402
from _harness import child_env, wait_port  # noqa: E402

from bfail.config import DEFAULT_STATE_DIR, Config, load_config  # noqa: E402
from bfail.errors import BFailError  # noqa: E402
from net.beacon import get_rsu  # noqa: E402
from net.failover import FIELDS, TrialParams, run_trial  # noqa: E402
from net.persistent import ConnPool  # noqa: E402
from net.records import write_csv  # noqa: E402
from net.state import load_keys  # noqa: E402
from net.vehicle_client import VehicleClient  # noqa: E402

TESTBED_NOTES = [
    "TESTBED: local credential store (dict) replaces the Hyperledger Fabric lookup.",
    "TESTBED ADDITION: 1-byte heartbeat vehicle->serving RSU; failure after hb_miss_count missed "
    "replies (or a closed connection if detect_on_close).",
    "TESTBED-ONLY: CTRL_KILL control byte makes RSU-A call os._exit; t_detect measured on the "
    "vehicle clock from sending it (D6).",
    "TESTBED ASSUMPTION: RSU-B <id, PU_R> from a static beacon list; PU_R authenticity assumed.",
    "TESTBED ASSUMPTION (D4): OBU stores PU_V and sigma_V besides <PID_V, M_V, N_V, O_V>.",
    "detect_on_close=0 is the main scenario (silent failure, e.g. power loss); "
    "detect_on_close=1 is the best case.",
    "D14: RSU-B background load 0/s and rsu_b_warm_rate auth/s (failover authentications against "
    "RSU-B from other registered vehicles, Poisson arrivals, separate process); conditions are "
    "labelled by the actual rate. In B-FAIL's network model the backup RSU is the neighbouring "
    "RSU serving its own region, so it is normally busy; 0/s = light-traffic region.",
    "D15: background traffic uses persistent TCP connections (several handshakes each); every "
    "measured handshake uses a fresh connection.",
]
SPLIT_NOTE = (
    "Phase 2 split mode (D16): vehicle + background on the vehicle host; RSU-A (respawn loop) and "
    "RSU-B on the RSU host, started by its agent; joined on hs_id after the USB transfer."
)
RSU_JOIN_COLS = ["outcome", "t_decode", "t_step2", "t_lookup", "t_step3", "t_step4", "t_encode"]


# --- rsus ---------------------------------------------------------------------------------------


def rsu_cmd(
    rsu: str, args: argparse.Namespace, allow_kill: bool, csv_path: str | None = None
) -> list[str]:
    cmd = [sys.executable, "-m", "net.rsu_server", "--rsu", rsu, "--state", str(args.state)]
    if args.config:
        cmd += ["--config", str(args.config)]
    if allow_kill:
        cmd.append("--allow-kill")
    if csv_path:
        cmd += ["--csv", str(csv_path)]  # rows written on SIGTERM (D14: RSU-B per-step times)
    return cmd


def cmd_rsus(args: argparse.Namespace) -> None:
    """RSU-B long-lived; RSU-A (--allow-kill) restarted ``failover.restart_delay_ms`` after exit.

    The delay keeps RSU-A's process start-up (same host as RSU-B) from competing for CPU with the
    vehicle's failover handshake to RSU-B; it must exceed any t_total.
    """

    def _term(signum: int, frame: Any) -> None:
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _term)
    restart_delay_s = load_config(args.config).restart_delay_ms / 1000.0
    log = open(args.log, "a") if args.log else subprocess.DEVNULL  # noqa: SIM115
    # The TEST-ONLY SK file goes to RSU-B only.
    b = subprocess.Popen(
        rsu_cmd("B", args, False, args.rsu_b_csv),
        env=child_env(),
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    env_a = child_env(extra_drop=("BFAIL_TEST_SK_FILE",))
    a = subprocess.Popen(rsu_cmd("A", args, True), env=env_a, stdout=log, stderr=subprocess.STDOUT)
    restarts = 0
    a_exited_at: float | None = None  # monotonic time RSU-A was seen dead; None while running
    try:
        while True:
            if b.poll() is not None:
                raise SystemExit(f"RSU-B exited unexpectedly (code {b.returncode})")
            if a_exited_at is None and a.poll() is not None:
                a_exited_at = time.monotonic()
            if a_exited_at is not None and time.monotonic() - a_exited_at >= restart_delay_s:
                restarts += 1
                a_exited_at = None
                a = subprocess.Popen(
                    rsu_cmd("A", args, True), env=env_a, stdout=log, stderr=subprocess.STDOUT
                )
            time.sleep(0.002)
    except KeyboardInterrupt:
        pass
    finally:
        for p in (a, b):
            if p.poll() is None:
                p.terminate()
        for p in (a, b):
            try:
                p.wait(timeout=30)  # RSU-B writes its CSV on SIGTERM
            except subprocess.TimeoutExpired:
                p.kill()
        if log is not subprocess.DEVNULL:
            log.close()


# --- bgload (D14) -------------------------------------------------------------------------------


def bg_vehicles(state: str | Path, measured: int, limit: int = 20) -> list[int]:
    """Registered vehicles for the background load: every index except the measured one."""
    n = len(load_keys(state)["vehicles"])
    idx = [i for i in range(n) if i != measured][:limit]
    if not idx:
        raise SystemExit("background load needs >= 2 registered vehicles (python -m net.ra_setup)")
    return idx


async def _bgload(args: argparse.Namespace) -> list[dict[str, Any]]:
    """Poisson arrivals at ``args.rate`` auth/s; each arrival = one normal failover authentication
    (Step-1 .. Step-5) with RSU-B by the next background vehicle.

    D15: background traffic runs on PERSISTENT TCP connections (``connections.
    load_handshakes_per_connection`` handshakes each; a connection serves one handshake at a time,
    so concurrent arrivals open more). Rows record conn / conn_seq / t_connect."""
    cfg = load_config(args.config)
    rng = random.Random(args.seed)
    clients = [VehicleClient(cfg, i, args.state) for i in args.bg_vehicles]
    for c in clients:
        c.login()
    beacon = get_rsu(cfg, args.bg_rsu, args.state)
    ep = cfg.rsu(args.bg_rsu)
    pool = ConnPool(ep.host, ep.port, cfg.load_handshakes_per_connection)
    rows: list[dict[str, Any]] = []
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    pc = time.perf_counter_ns
    tasks: set[asyncio.Task[None]] = set()

    async def one(k: int, c: VehicleClient) -> None:
        t0 = pc()
        row: dict[str, Any] = {"k": k, "vehicle": c.index, "ok": 0, "error": "", "t_start_abs": t0,
                               "t_done_abs": 0, "hs_id": "", "t_total": 0, "conn": -1,
                               "conn_seq": -1, "t_connect": 0}  # fmt: skip
        conn = None
        try:
            conn = await pool.acquire()
            row.update(conn=conn.id, conn_seq=conn.used, t_connect=conn.t_connect * conn.fresh)
            _sk, rec = await c.handshake_on(conn.reader, conn.writer, args.bg_rsu, beacon)
            row.update(ok=1, hs_id=rec["hs_id"], t_total=rec["t_total"])
        except (BFailError, OSError, asyncio.IncompleteReadError) as exc:
            row["error"] = type(exc).__name__
        finally:
            if conn is not None:
                await pool.release(conn, bool(row["ok"]))
        row["t_done_abs"] = pc()
        rows.append(row)

    k = 0
    next_t = loop.time()
    while not stop.is_set():
        next_t += rng.expovariate(args.rate)
        try:
            await asyncio.wait_for(stop.wait(), max(0.0, next_t - loop.time()))
            break
        except asyncio.TimeoutError:
            pass
        t = asyncio.create_task(one(k, clients[k % len(clients)]))
        tasks.add(t)
        t.add_done_callback(tasks.discard)
        k += 1
    if tasks:
        await asyncio.wait(tasks, timeout=5)
    await pool.close_all()
    args.pool_stats = {"connections_opened": pool.opened, "connections_closed": pool.closed}
    return rows


def cmd_bgload(args: argparse.Namespace) -> None:
    if not args.rate or args.rate <= 0:
        raise SystemExit("bgload needs --rate > 0")
    rows = asyncio.run(_bgload(args))
    write_csv(args.csv, rows)
    ok = [r for r in rows if r["ok"]]
    span = (
        (max(r["t_done_abs"] for r in rows) - min(r["t_start_abs"] for r in rows)) / 1e9
        if rows
        else 0
    )
    summary = {
        "rate_target": args.rate,
        "handshakes": len(rows),
        "ok": len(ok),
        "achieved_rate": round(len(rows) / span, 3) if span else None,
        "vehicles": args.bg_vehicles,
        "seed": args.seed,
        "rsu": args.bg_rsu,
        "connections": "persistent (D15)",
        "handshakes_per_connection": load_config(args.config).load_handshakes_per_connection,
        **getattr(args, "pool_stats", {}),
    }
    Path(args.csv).with_suffix(".json").write_text(json.dumps(summary, indent=1))


def start_bgload(
    args: argparse.Namespace, out_dir: Path, rate: float, seed: int
) -> subprocess.Popen[bytes]:
    csv_path = out_dir / f"bgload_rate{rate:g}.csv"
    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "bgload",
        "--rate",
        str(rate),
        "--seed",
        str(seed),
        "--csv",
        str(csv_path),
        "--state",
        str(args.state),
        "--bg-vehicles",
        *map(str, bg_vehicles(args.state, args.vehicle)),
    ]
    if args.config:
        cmd += ["--config", str(args.config)]
    log = (out_dir / "bgload.log").open("a")
    return subprocess.Popen(cmd, env=child_env(), stdout=log, stderr=subprocess.STDOUT)


def stop_bgload(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
    if proc.returncode not in (0, None):
        raise SystemExit(f"bgload exited with code {proc.returncode} (see bgload.log)")


# --- vehicle ------------------------------------------------------------------------------------


def combos(cfg: Config, detect_override: bool | None) -> list[tuple[bool, int, int]]:
    docs = [detect_override] if detect_override is not None else cfg.detect_on_close
    return [(d, i, m) for d in docs for i in cfg.hb_intervals_ms for m in cfg.hb_miss_counts]


async def run_vehicle(args: argparse.Namespace, cfg: Config, out_dir: Path) -> list[dict[str, Any]]:
    seed = args.seed if args.seed is not None else secrets.randbits(32)
    rng = random.Random(seed)
    lo, hi = cfg.kill_delay_ms

    def n_trials(doc: bool) -> int:
        return args.trials if args.trials is not None else cfg.failover_trials(doc)

    login_fo = args.login_on_failover or cfg.login_on_failover
    plan = combos(cfg, args.detect_on_close)
    rates = args.bg_rates if args.bg_rates is not None else cfg.rsu_b_background_rates
    bg_warm_s = cfg.rsu_b_background_warmup_ms / 1000.0
    ep_a, ep_b = cfg.rsu("A"), cfg.rsu("B")

    meta = sysinfo.Meta(
        "E3 failover",
        cfg,
        {
            "trials_per_combination": {
                "detect_on_close=false": n_trials(False),
                "detect_on_close=true": n_trials(True),
            },
            "combinations": [
                {"detect_on_close": d, "hb_interval_ms": i, "hb_miss_count": m} for d, i, m in plan
            ],
            "login_on_failover": login_fo,
            "kill_delay_ms_uniform": [lo, hi],
            "detect_timeout_ms": cfg.detect_timeout_ms,
            "rsu_a_restart_delay_ms": cfg.restart_delay_ms,
            "seed": seed,
            "rsu_a": f"{ep_a.host}:{ep_a.port}",
            "rsu_b": f"{ep_b.host}:{ep_b.port}",
            "vehicle_index": args.vehicle,
            "timer": "time.perf_counter_ns (vehicle clock only), raw ns",
            "run_definition": "the whole sweep is one run (snapshot before/after)",
            "rsu_b_background_rate": rates,
            "rsu_b_background_warmup_ms": cfg.rsu_b_background_warmup_ms,
            "conditions": {f"{r:g}": f"RSU-B load {r:g}/s" for r in rates},
            "background_load": "separate bgload process on the vehicle host; Poisson arrivals; "
            "normal failover authentications with RSU-B by other registered vehicles "
            f"{bg_vehicles(args.state, args.vehicle)}; seed = run seed + block index (D14)",
            "connections": {
                "measured": "fresh TCP connection per handshake (RSU-A initial, RSU-B failover)",
                "background": "persistent TCP connections (D15)",
                "load_handshakes_per_connection": cfg.load_handshakes_per_connection,
            },
        },
        TESTBED_NOTES,
        out_dir,
    )
    before = sysinfo.snapshot()

    client = VehicleClient(cfg, args.vehicle, args.state)
    client.login()
    rows: list[dict[str, Any]] = []
    csv_path = out_dir / "failover.csv"
    with csv_path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        trial = 0
        for bi, rate in enumerate(rates):
            bg = None
            if rate > 0:
                bg = start_bgload(args, out_dir, rate, seed + bi + 1)
                await asyncio.sleep(bg_warm_s)  # RSU-B reaches its loaded state first
            try:
                for doc, interval, miss in plan:
                    for _ in range(n_trials(doc)):
                        # wait until the restarted RSU-A is listening again before the next trial
                        wait_port(
                            ep_a.host, ep_a.port, timeout_s=cfg.restart_delay_ms / 1000.0 + 10.0
                        )
                        p = TrialParams(
                            hb_interval_ms=interval,
                            hb_miss_count=miss,
                            detect_on_close=doc,
                            login_on_failover=login_fo,
                            kill_delay_ms=rng.uniform(lo, hi),
                            detect_timeout_ms=cfg.detect_timeout_ms,
                        )
                        res = await run_trial(client, trial, p)
                        res.row["rsu_b_background_rate"] = rate
                        w.writerow(res.row)
                        f.flush()
                        rows.append(res.row)
                        trial += 1
                        if not args.quiet:
                            r = res.row
                            status = "ok " if r["success"] else f"FAIL {r['error']}"
                            print(
                                f"#{trial:4d} bg={rate:g}/s close={int(doc)} "
                                f"hb={interval:4d}ms miss={miss} "
                                f"{status:4s} cause={r['detect_cause']:6s} "
                                f"t_detect={r['t_detect'] / 1e6:8.2f} ms  "
                                f"t_total={r['t_total'] / 1e6:8.2f} ms",
                                flush=True,
                            )
            finally:
                stop_bgload(bg)

    meta.add_run(1, before, sysinfo.snapshot(), file=csv_path.name)
    meta.finish(trials_total=len(rows), trials_ok=sum(r["success"] for r in rows))
    return rows


def print_summary(rows: list[dict[str, Any]]) -> None:
    print("\nConsole summary (orientation only — paper numbers come from analysis/):")
    print(
        f"{'bg/s':>5} {'close':>5} {'hb_ms':>6} {'miss':>4} {'ok/n':>7} {'causes':>18} "
        f"{'med t_detect ms':>16} {'med t_hs_b ms':>14} {'med t_total ms':>15}"
    )

    def key(r: dict[str, Any]) -> tuple[Any, ...]:
        return (
            r["rsu_b_background_rate"],
            r["detect_on_close"],
            r["hb_interval_ms"],
            r["hb_miss_count"],
        )

    keys: list[tuple[Any, ...]] = []
    for r in rows:
        if key(r) not in keys:
            keys.append(key(r))
    for k in keys:
        grp = [r for r in rows if key(r) == k]
        ok = [r for r in grp if r["success"]]
        causes: dict[str, int] = {}
        for r in ok:
            causes[r["detect_cause"]] = causes.get(r["detect_cause"], 0) + 1
        cs = ",".join(f"{c}:{n}" for c, n in sorted(causes.items())) or "-"
        md = f"{statistics.median(r['t_detect'] for r in ok) / 1e6:.2f}" if ok else "-"
        mh = f"{statistics.median(r['t_handshake_b'] for r in ok) / 1e6:.2f}" if ok else "-"
        mt = f"{statistics.median(r['t_total'] for r in ok) / 1e6:.2f}" if ok else "-"
        print(
            f"{k[0]:>5g} {k[1]:>5} {k[2]:>6} {k[3]:>4} {len(ok):>3}/{len(grp):<3} {cs:>18} "
            f"{md:>16} {mh:>14} {mt:>15}"
        )
    errs = [r["error"] for r in rows if not r["success"]]
    if errs:
        print(f"failures: {len(errs)} -> {sorted(set(errs))}")


def join(out: Path, rsu_csv: Path) -> dict[str, Any]:
    """D14: failover.csv ⋈ RSU-B rows on hs_id_b -> failover_joined.csv (rsu_* columns).

    RSU-B rows that do not belong to a measured trial are the background handshakes.
    """
    with (out / "failover.csv").open(newline="") as f:
        trials = list(csv.DictReader(f))
    with Path(rsu_csv).open(newline="") as f:
        rsu = list(csv.DictReader(f))
    by_id = {r["hs_id"]: r for r in rsu if r.get("hs_id")}
    joined, unmatched = [], 0
    for t in trials:
        row: dict[str, Any] = dict(t)
        s = by_id.get(t.get("hs_id_b", ""))
        if t.get("success") == "1" and s is None:
            unmatched += 1
        for c in RSU_JOIN_COLS:
            row[f"rsu_{c}"] = s[c] if s is not None else ""
        joined.append(row)
    write_csv(out / "failover_joined.csv", joined)
    measured = {t["hs_id_b"] for t in trials if t.get("hs_id_b")}
    stats = {
        "rsu_csv": str(rsu_csv),
        "rsu_rows": len(rsu),
        "trials": len(trials),
        "trials_ok_unmatched": unmatched,
        "rsu_rows_background": sum(1 for r in rsu if r.get("hs_id") not in measured),
    }
    mp = out / "meta.json"
    if mp.exists():
        meta = json.loads(mp.read_text())
        meta["join"] = stats
        mp.write_text(json.dumps(meta, indent=1, default=str))
    return stats


def make_out_dir(args: argparse.Namespace) -> Path:
    return _harness.out_dir("failover", args.out)


def cmd_vehicle(args: argparse.Namespace) -> list[dict[str, Any]]:
    cfg = load_config(args.config)
    out = make_out_dir(args)
    rows = asyncio.run(run_vehicle(args, cfg, out))
    print_summary(rows)
    print(f"\nwrote {out / 'failover.csv'} and {out / 'meta.json'}")
    for n in TESTBED_NOTES:
        print(n)
    return rows


def cmd_split(args: argparse.Namespace) -> None:
    """Phase 2 vehicle host (D16): the RSU host's agent runs `rsus`; join later on the Mac."""
    import _agent

    cfg = load_config(args.config)
    out = make_out_dir(args)
    args.out = str(out)
    TESTBED_NOTES.append(SPLIT_NOTE)
    with _agent.split_session(cfg, args.state, "failover", out) as ag:
        h = ag.start("failover_rsus")
        try:
            cmd_vehicle(args)
        finally:
            ag.stop(h)
    print(f"\nRSU-B rows are on the RSU host. After the USB transfer, on the Mac:\n"
          f"  python bench/split_join.py results/raw/<pi-host>/failover/{out.name}")  # fmt: skip


def cmd_local(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    out = make_out_dir(args)
    args.out = str(out)
    cmd = [sys.executable, str(Path(__file__).resolve()), "rsus", "--state", str(args.state)]
    cmd += ["--log", str(out / "rsus.log"), "--rsu-b-csv", str(out / "rsu_B.csv")]
    if args.config:
        cmd += ["--config", str(args.config)]
    rsus = subprocess.Popen(cmd, env=child_env())
    try:
        for name in ("A", "B"):
            ep = cfg.rsu(name)
            wait_port(ep.host, ep.port)
        cmd_vehicle(args)
    finally:
        rsus.send_signal(signal.SIGTERM)
        try:
            rsus.wait(timeout=60)  # RSU-B writes rsu_B.csv on SIGTERM
        except subprocess.TimeoutExpired:
            rsus.kill()
    if (out / "rsu_B.csv").exists():
        print(f"join: {json.dumps(join(out, out / 'rsu_B.csv'))}")
    else:
        print("WARNING: rsu_B.csv missing — RSU-B per-step times not joined")


def parse_bool(s: str) -> bool:
    v = s.strip().lower()
    if v in ("true", "1", "yes"):
        return True
    if v in ("false", "0", "no"):
        return False
    raise argparse.ArgumentTypeError(f"expected true|false, got {s!r}")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument(
        "mode",
        nargs="?",
        default="local",
        choices=["local", "split", "rsus", "vehicle", "bgload", "join"],
    )
    ap.add_argument("dir", nargs="?", default=None, help="join: the failover results folder")
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument("--state", default=str(DEFAULT_STATE_DIR))
    ap.add_argument(
        "--trials",
        type=int,
        default=None,
        help="per combination, both modes (default: failover.trials_silent / trials_close)",
    )
    ap.add_argument("--bg-rsu", default="B", choices=["A", "B"], help="bgload: target RSU")
    ap.add_argument(
        "--detect-on-close",
        type=parse_bool,
        default=None,
        help="run only this value (default: sweep failover.detect_on_close)",
    )
    ap.add_argument("--login-on-failover", action="store_true")
    ap.add_argument("--vehicle", type=int, default=0, help="vehicle index in state/keys.json")
    ap.add_argument("--seed", type=int, default=None, help="kill-delay RNG seed (recorded)")
    ap.add_argument("--out", default=None, help="output folder (default results/raw/...)")
    ap.add_argument("--log", default=None, help="rsus: append RSU stdout/stderr here")
    ap.add_argument("-q", "--quiet", action="store_true", help="no per-trial lines")
    ap.add_argument(
        "--bg-rates",
        type=float,
        nargs="+",
        default=None,
        help="RSU-B background auth/s per block (default failover.rsu_b_background_rate)",
    )
    ap.add_argument("--rsu-b-csv", default=None, help="rsus: RSU-B writes its rows here (D14)")
    ap.add_argument("--rsu-csv", default=None, help="join: RSU-B CSV written by `rsus`")
    ap.add_argument("--rate", type=float, default=None, help="bgload: auth/s")
    ap.add_argument("--csv", default=None, help="bgload: output CSV")
    ap.add_argument("--bg-vehicles", type=int, nargs="+", default=None, help="bgload: indices")
    args = ap.parse_args(argv)
    if args.mode == "bgload":
        cmd_bgload(args)
        return
    if args.mode == "join":
        if not args.dir or not args.rsu_csv:
            ap.error("join needs DIR and --rsu-csv")
        print(json.dumps(join(Path(args.dir), Path(args.rsu_csv))))
        return
    if args.mode == "rsus":
        cmd_rsus(args)
    elif args.mode == "split":
        cmd_split(args)
    elif args.mode == "vehicle":
        cmd_vehicle(args)
    else:
        cmd_local(args)


if __name__ == "__main__":
    main()
