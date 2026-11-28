"""E2 — failover handshake over the network (docs/METHODOLOGY.md).

N handshakes × R runs, vehicle client ↔ RSU-A server, each over a fresh TCP connection.
Per handshake (raw ns, each duration on ONE machine's clock; never cross-machine differences):
  vehicle: t_login (OBU login before the handshake, not in t_total), t_connect (not in t_total),
           t_step1, t_encode, t_rtt (MSG1 sent → MSG2 received), t_decode, t_step5,
           t_total (start of Step-1 → SK' established)
  RSU:     t_decode, t_step2 (includes the lookup), t_lookup, t_step3, t_step4, t_encode
Vehicle and RSU rows are joined on ``hs_id`` = first 8 bytes of M_D (already in MSG1).
Also 100 pings: TCP connect, 1-byte heartbeat echo, close (t_connect, t_echo, t_connect_echo).

Subcommands (Phase 2 only needs config changes):
  local    RSU-A subprocess + vehicle on this machine, then join          [default, Phase 1]
  split    Phase 2 vehicle host: RSU-A started by the RSU host's agent    [Pi, D16]
  rsu      run RSU-A, write rsu_A.csv + meta_rsu.json on Ctrl-C/SIGTERM   [RSU host]
  vehicle  pings + handshakes, write vehicle_run<r>.csv + meta.json        [vehicle host]
  join     DIR --rsu-csv PATH: join vehicle_run<r>.csv with the RSU CSV -> handshake_run<r>.csv

TESTBED: local credential store replaces the Hyperledger Fabric lookup. OBU stores PU_V/σ_V (D4).
PU_R from the static beacon list (authenticity assumed).

Usage:
  python bench/handshake.py [local] [--warmup 100] [-n 1000] [--runs 5] [--pings 100]
  python bench/handshake.py rsu --out DIR
  python bench/handshake.py vehicle [--warmup ...] [-n ...] [--runs ...]
  python bench/handshake.py join DIR --rsu-csv PATH
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import gc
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
import sysinfo  # noqa: E402

from bfail import messages  # noqa: E402
from bfail.config import DEFAULT_STATE_DIR, Config, load_config  # noqa: E402
from bfail.errors import BFailError  # noqa: E402
from net.beacon import get_rsu  # noqa: E402
from net.records import write_csv  # noqa: E402
from net.vehicle_client import VehicleClient  # noqa: E402

CONDITION_NOTE = (
    "D14: warm = back-to-back handshakes (gap 0); cold = untimed idle gap before every handshake. "
    "In B-FAIL's network model the backup RSU is the neighbouring RSU serving its own region, so "
    "it is normally busy (warm); cold = light-traffic region."
)


def per_run(args: argparse.Namespace, gap_ms: int) -> int:
    """Handshakes per run: warm = -n; cold = cold_handshakes / runs (rounded up), at most -n."""
    if gap_ms == 0:
        return int(args.n)
    return min(int(args.n), -(-int(args.cold_handshakes) // int(args.runs)))


def condition(gap_ms: int) -> str:
    """D14 label of an E2 gap: 0 -> warm, > 0 -> cold."""
    return "warm" if gap_ms == 0 else "cold"


TESTBED_NOTES = [
    "TESTBED: local credential store (dict) replaces the Hyperledger Fabric lookup.",
    "TESTBED ASSUMPTION (D4): OBU stores PU_V and sigma_V besides <PID_V, M_V, N_V, O_V>.",
    "TESTBED ASSUMPTION: PU_R from the static beacon list; authenticity assumed.",
    "Durations use one machine's clock only; vehicle and RSU rows joined on hs_id = M_D[:8].",
    "Ping = TCP connect + 1-byte heartbeat echo (testbed addition) + close.",
    CONDITION_NOTE,
]
LOCAL_NOTE = "Phase 1 local mode: vehicle and RSU-A on the same host over loopback (CPU shared)."

VEHICLE_COLS = [
    "t_login",
    "t_connect",
    "t_step1",
    "t_encode",
    "t_rtt",
    "t_decode",
    "t_step5",
    "t_total",
    "tx_bytes",
    "rx_bytes",
]
RSU_COLS = ["t_decode", "t_step2", "t_lookup", "t_step3", "t_step4", "t_encode", "store"]


# --- vehicle --------------------------------------------------------------------------------------


async def ping_once(host: str, port: int) -> dict[str, int]:
    pc = time.perf_counter_ns
    t0 = pc()
    reader, writer = await asyncio.open_connection(host, port)
    t1 = pc()
    try:
        writer.write(bytes([messages.HEARTBEAT]))
        await writer.drain()
        echo = await reader.readexactly(1)
        t2 = pc()
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionError:
            pass
    if echo[0] != messages.HEARTBEAT:
        raise RuntimeError(f"unexpected echo byte 0x{echo[0]:02x}")
    return {"t_connect": t1 - t0, "t_echo": t2 - t1, "t_connect_echo": t2 - t0}


async def one_handshake(client: VehicleClient, beacon: Any) -> dict[str, Any]:
    client.login()  # t_login measured per handshake (stored in the record by the client)
    try:
        _sk, rec = await client.handshake("A", beacon=beacon)
    except BFailError as exc:  # RemoteError carries the RSU's exception name in str(exc)
        return {"ok": 0, "error": f"{type(exc).__name__}:{exc}"}
    return {"ok": 1, "error": "", **rec}


async def run_vehicle(args: argparse.Namespace, cfg: Config, out: Path, notes: list[str]) -> None:
    ep = cfg.rsu("A")
    meta = sysinfo.Meta(
        "E2 handshake (vehicle side)",
        cfg,
        {
            "warmup_handshakes": args.warmup,
            "handshakes_per_run": args.n,
            "runs": args.runs,
            "pings": args.pings,
            "rsu": f"RSU-A {ep.host}:{ep.port}",
            "vehicle_index": args.vehicle,
            "login": "OBU login before every handshake (t_login), not part of t_total",
            "connection": "fresh TCP connection per handshake (t_connect not part of t_total)",
            "gc": "disabled on the vehicle during each run; RSU process default",
            "gap_ms": args.gaps,
            "conditions": {str(g): condition(g) for g in args.gaps},
            "gap_definition": "untimed asyncio.sleep before every measured handshake (D14); "
            "each gap is its own block of runs, run numbers are consecutive across blocks",
            "handshakes_per_run_by_gap": {str(g): per_run(args, g) for g in args.gaps},
            "cold_handshakes_total": args.cold_handshakes,
            "delta_t_seconds": cfg.delta_t,
            "beacon_mode": cfg.beacon_mode,
        },
        notes,
        out,
    )
    client = VehicleClient(cfg, args.vehicle, args.state)
    beacon = get_rsu(cfg, "A", args.state)

    pings = []
    for i in range(args.pings):
        pings.append({"i": i, **(await ping_once(ep.host, ep.port))})
    write_csv(out / "ping.csv", pings)

    warm = [{"i": i, **(await one_handshake(client, beacon))} for i in range(args.warmup)]
    write_csv(out / "vehicle_warmup.csv", warm)  # not results; lets the join exclude them

    all_rows: list[dict[str, Any]] = []
    r = 0
    for gap in args.gaps:  # D14: one block of runs per condition (0 = warm, > 0 = cold)
        for _ in range(args.runs):
            r += 1
            before = sysinfo.snapshot()
            rows: list[dict[str, Any]] = []
            gc.collect()
            gc.disable()
            try:
                for i in range(per_run(args, gap)):
                    if gap:
                        await asyncio.sleep(gap / 1000.0)  # untimed idle gap (cold condition)
                    rec = await one_handshake(client, beacon)
                    rows.append({"run": r, "i": i, "gap_ms": gap, **rec})
            finally:
                gc.enable()
            after = sysinfo.snapshot()
            path = out / f"vehicle_run{r}.csv"
            write_csv(path, rows)
            ok = sum(x["ok"] for x in rows)
            meta.add_run(
                r,
                before,
                after,
                file=path.name,
                ok=ok,
                failed=len(rows) - ok,
                gap_ms=gap,
                condition=condition(gap),
            )
            med = (
                statistics.median(x["t_total"] for x in rows if x["ok"]) / 1e6
                if ok
                else float("nan")
            )
            print(
                f"run {r} ({condition(gap)}, gap {gap} ms): {ok}/{len(rows)} ok, "
                f"median t_total {med:.3f} ms",
                flush=True,
            )
            all_rows += rows
    meta.finish(
        ping_file="ping.csv",
        warmup_file="vehicle_warmup.csv",
        handshakes_ok=sum(x["ok"] for x in all_rows),
        handshakes_failed=sum(1 - x["ok"] for x in all_rows),
    )


# --- join -----------------------------------------------------------------------------------------


def _read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def join(out: Path, rsu_csv: Path) -> dict[str, Any]:
    """Inner-join vehicle_run<r>.csv with the RSU CSV on hs_id; counts every unmatched row."""
    rsu_rows = _read_csv(rsu_csv)
    by_id: dict[str, dict[str, str]] = {}
    dup = 0
    for row in rsu_rows:
        if row.get("hs_id"):
            dup += row["hs_id"] in by_id
            by_id[row["hs_id"]] = row
    warm_path = out / "vehicle_warmup.csv"
    warm_rows = _read_csv(warm_path) if warm_path.exists() else []
    warm_ids = {r["hs_id"] for r in warm_rows if r.get("hs_id")}
    stats: dict[str, Any] = {
        "rsu_csv": str(rsu_csv),
        "rsu_rows": len(rsu_rows),
        "rsu_rows_error": sum(r["outcome"] != "ok" for r in rsu_rows),
        "rsu_duplicate_hs_id": dup,
        "rsu_rows_warmup": len(warm_ids & by_id.keys()),
        "runs": {},
    }
    matched_ids: set[str] = set()
    for vpath in sorted(out.glob("vehicle_run*.csv")):
        r = vpath.stem.removeprefix("vehicle_run")
        joined, unmatched, failed = [], 0, 0
        for v in _read_csv(vpath):
            if v["ok"] != "1":
                failed += 1
                continue
            s = by_id.get(v["hs_id"])
            if s is None or s["outcome"] != "ok":
                unmatched += 1
                continue
            matched_ids.add(v["hs_id"])
            row: dict[str, Any] = {
                "run": v["run"],
                "i": v["i"],
                "hs_id": v["hs_id"],
                "gap_ms": v.get("gap_ms", "0"),
            }
            row.update({c: v[c] for c in VEHICLE_COLS})
            row.update({f"rsu_{c}": s[c] for c in RSU_COLS})
            row["rsu_rx_bytes"], row["rsu_tx_bytes"] = s["rx_bytes"], s["tx_bytes"]
            joined.append(row)
        write_csv(out / f"handshake_run{r}.csv", joined)
        stats["runs"][r] = {"joined": len(joined), "vehicle_failed": failed, "unmatched": unmatched}
    stats["rsu_rows_unmatched_non_warmup"] = len(by_id.keys() - matched_ids - warm_ids)
    meta_path = out / "meta.json"
    if meta_path.exists():
        meta = json.loads(meta_path.read_text())
        meta["join"] = stats
        meta_path.write_text(json.dumps(meta, indent=1, default=str))
    return stats


def summary(out: Path) -> None:
    print("\nConsole summary (orientation only — paper numbers come from analysis/):")
    rows: list[dict[str, str]] = []
    for p in sorted(out.glob("handshake_run*.csv")):
        rr = _read_csv(p)
        rows += rr
        if rr:
            m = statistics.median(int(x["t_total"]) for x in rr) / 1e6
            print(f"  {p.name}: n={len(rr)} median t_total {m:.3f} ms")
    if rows:
        print(f"  all runs: n={len(rows)}, medians (µs):")
        for c in ["t_login", "t_connect", "t_step1", "t_rtt", "t_step5", "t_total"] + [
            f"rsu_{c}" for c in RSU_COLS if c != "store"
        ]:
            print(f"    {c:16s} {statistics.median(int(x[c]) for x in rows) / 1e3:11.3f}")
    ping = out / "ping.csv"
    if ping.exists():
        pr = _read_csv(ping)
        e = statistics.median(int(x["t_echo"]) for x in pr) / 1e6
        ce = statistics.median(int(x["t_connect_echo"]) for x in pr) / 1e6
        print(f"  ping (n={len(pr)}): median echo RTT {e:.3f} ms, connect+echo {ce:.3f} ms")


# --- subcommands ----------------------------------------------------------------------------------


def rsu_cmd(args: argparse.Namespace, csv_path: Path) -> list[str]:
    cmd = [sys.executable, "-m", "net.rsu_server", "--rsu", "A", "--state", str(args.state)]
    cmd += ["--csv", str(csv_path)]
    if args.config:
        cmd += ["--config", str(args.config)]
    return cmd


def stop(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()


def cmd_rsu(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    out = _harness.out_dir("handshake", args.out)
    meta = sysinfo.Meta(
        "E2 handshake (RSU side)",
        cfg,
        {"rsu": "A", "csv": "rsu_A.csv"},
        TESTBED_NOTES,
        out,
        filename="meta_rsu.json",
    )

    def _term(signum: int, frame: Any) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _term)  # stop the child cleanly so it writes its CSV
    before = sysinfo.snapshot()
    with (out / "rsu.log").open("a") as log:
        proc = subprocess.Popen(
            rsu_cmd(args, out / "rsu_A.csv"),
            env=_harness.child_env(),
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            proc.wait()
        except KeyboardInterrupt:
            pass
        finally:
            stop(proc)
    meta.add_run(1, before, sysinfo.snapshot(), file="rsu_A.csv")
    meta.finish()
    print(f"wrote {out / 'rsu_A.csv'} and {out / 'meta_rsu.json'}")


def cmd_vehicle(args: argparse.Namespace, notes: list[str] | None = None) -> Path:
    cfg = load_config(args.config)
    out = _harness.out_dir("handshake", args.out)
    asyncio.run(run_vehicle(args, cfg, out, notes or TESTBED_NOTES))
    print(f"wrote vehicle CSVs, ping.csv and meta.json to {out}")
    return out


SPLIT_NOTE = (
    "Phase 2 split mode (D16): vehicle on the vehicle host, RSU-A on the RSU host (started by its "
    "agent); rows joined on hs_id after the USB transfer."
)


def cmd_split(args: argparse.Namespace) -> None:
    """Phase 2 vehicle host (D16): RSU-A is started on the RSU host by its agent."""
    import _agent

    cfg = load_config(args.config)
    out = _harness.out_dir("handshake", args.out)
    args.out = str(out)
    with _agent.split_session(cfg, args.state, "handshake", out) as ag:
        h = ag.start("rsu", rsu="A")
        try:
            cmd_vehicle(args, TESTBED_NOTES + [SPLIT_NOTE])
        finally:
            ag.stop(h)
    print(f"\nRSU-A rows are on the RSU host. After the USB transfer, on the Mac:\n"
          f"  python bench/split_join.py results/raw/<pi-host>/handshake/{out.name}")  # fmt: skip


def cmd_local(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    out = _harness.out_dir("handshake", args.out)
    args.out = str(out)
    ep = cfg.rsu("A")
    rsu_csv = out / "rsu_A.csv"
    with (out / "rsu.log").open("a") as log:
        proc = subprocess.Popen(
            rsu_cmd(args, rsu_csv), env=_harness.child_env(), stdout=log, stderr=subprocess.STDOUT
        )
        try:
            _harness.wait_port(ep.host, ep.port)
            cmd_vehicle(args, TESTBED_NOTES + [LOCAL_NOTE])
        finally:
            stop(proc)  # SIGTERM -> RSU writes rsu_A.csv
    stats = join(out, rsu_csv)
    print(f"join: {json.dumps(stats)}")
    summary(out)
    for n in TESTBED_NOTES + [LOCAL_NOTE]:
        print(n)


def cmd_join(args: argparse.Namespace) -> None:
    out = Path(args.dir)
    stats = join(out, Path(args.rsu_csv))
    print(f"join: {json.dumps(stats)}")
    summary(out)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument(
        "mode", nargs="?", default="local", choices=["local", "split", "rsu", "vehicle", "join"]
    )
    ap.add_argument("dir", nargs="?", default=None, help="join: the vehicle results folder")
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument("--state", default=str(DEFAULT_STATE_DIR))
    ap.add_argument("--warmup", type=int, default=None, help="default: bench.warmup")
    ap.add_argument("-n", type=int, default=None, help="handshakes per run (bench.iterations)")
    ap.add_argument("--runs", type=int, default=None, help="default: bench.runs")
    ap.add_argument("--pings", type=int, default=100)
    ap.add_argument(
        "--cold-handshakes",
        type=int,
        default=None,
        help="total per cold gap over all runs (default: handshake.cold_handshakes)",
    )
    ap.add_argument(
        "--gaps",
        type=int,
        nargs="+",
        default=None,
        help="idle gap(s) before each handshake, ms (default: handshake.gap_ms)",
    )
    ap.add_argument("--vehicle", type=int, default=0, help="vehicle index in state/keys.json")
    ap.add_argument("--out", default=None, help="output folder (default results/raw/...)")
    ap.add_argument("--rsu-csv", default=None, help="join: RSU CSV written by `rsu` mode")
    args = ap.parse_args(argv)
    if args.mode == "join":
        if not args.dir or not args.rsu_csv:
            ap.error("join needs DIR and --rsu-csv")
        cmd_join(args)
        return
    bc = load_config(args.config).data.get("bench", {})
    args.warmup = args.warmup if args.warmup is not None else int(bc.get("warmup", 100))
    args.n = args.n if args.n is not None else int(bc.get("iterations", 1000))
    args.runs = args.runs if args.runs is not None else int(bc.get("runs", 5))
    hc = load_config(args.config)
    args.gaps = args.gaps if args.gaps is not None else hc.handshake_gaps_ms
    if args.cold_handshakes is None:
        args.cold_handshakes = hc.handshake_cold_total
    if args.mode == "rsu":
        cmd_rsu(args)
    elif args.mode == "split":
        cmd_split(args)
    elif args.mode == "vehicle":
        cmd_vehicle(args)
    else:
        cmd_local(args)


if __name__ == "__main__":
    main()
