"""Evidence demo of one failover (Fig. C) — vehicle side, console only, no files written.

Same sequence and the same unmodified building blocks as one E3 trial (``net.failover.run_trial``):
handshake with RSU-A → heartbeats to RSU-A → TESTBED-ONLY CTRL_KILL stops RSU-A (D6) → missed
heartbeats → RSU-A declared failed (t_detect) → RSU-B from the static beacon list → handshake with
RSU-B → SK' fingerprint and t_total (CTRL_KILL sent → SK' with RSU-B, as in E3).

With --demo every event is printed as a timestamped line (UTC). Without --demo only the summary is
printed. A watcher task reads the heartbeat monitor's counters to print heartbeat lines; it never
changes them. This is NOT a measurement: E3 numbers come from bench/failover.py via analysis/.

Needs, on the RSU host (Mac in Phase 2; same host for loopback):
  PYTHONPATH=src python -m net.rsu_server --rsu A --allow-kill --demo
  PYTHONPATH=src python -m net.rsu_server --rsu B --demo
Then on the vehicle host (Pi in Phase 2):
  python bench/demo_failover.py --demo [--hb-interval-ms 100] [--hb-miss-count 3]

Secrets are never printed (no keys, PIN, ID or SK; only fingerprint = first 8 hex of SHA-256(SK)).
TESTBED: local credential store replaces the blockchain lookup; heartbeat, CTRL_KILL and the static
beacon list are testbed additions; OBU stores PU_V/σ_V (D4).
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bfail.config import DEFAULT_STATE_DIR, load_config  # noqa: E402
from net.beacon import get_rsu  # noqa: E402
from net.demo import (  # noqa: E402
    CONSOLE_NOTE,
    DemoLog,
    capture_connections,
    demo_handshake,
    demo_login,
    fingerprint,
    fmt_addr,
    git_commit,
    ms,
)
from net.heartbeat import CAUSE_CLOSED, HeartbeatMonitor  # noqa: E402
from net.vehicle_client import VehicleClient  # noqa: E402


class _Quiet(DemoLog):
    """DemoLog that prints nothing (run without --demo)."""

    def at(self, pc_ns: int, msg: str) -> None:
        pass


async def _watch(hb: HeartbeatMonitor, log: DemoLog, poll_s: float) -> None:
    """Print a line for every heartbeat reply / miss by reading the monitor's counters."""
    replies = misses = 0
    while not hb.failed.is_set():
        if hb.hb_replies > replies:
            replies = hb.hb_replies
            log.at(hb.t_last_good_ns, f"heartbeat reply #{replies} from RSU-A")
        if hb.misses > misses:
            misses = hb.misses
            log.now(f"heartbeat missed ({misses}/{hb.miss_count})")
        elif hb.misses < misses:
            misses = hb.misses
        await asyncio.sleep(poll_s)


async def run(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    log: DemoLog = DemoLog("OBU") if args.demo else _Quiet("OBU")
    if args.demo:
        log.banner(f"failover demo, vehicle {args.vehicle}: RSU-A -> RSU-B", cfg)
    else:
        print(f"git commit : {git_commit()}")
    print(f"heartbeat: every {args.hb_interval_ms} ms, failure after {args.hb_miss_count} missed "
          f"replies; detect_on_close={args.detect_on_close} "
          f"({'best case' if args.detect_on_close else 'silent failure, main E3 scenario'}); "
          f"CTRL_KILL after {args.kill_delay_ms} ms", flush=True)

    client = VehicleClient(cfg, args.vehicle, args.state)
    demo_login(client, log)

    log.now("--- phase 1: attach to RSU-A ------------------------------------------------")
    await demo_handshake(client, log, "A")

    ep_a = cfg.rsu("A")
    with capture_connections() as conns:
        reader, writer = await asyncio.open_connection(ep_a.host, ep_a.port)
    local, peer = conns[-1]
    hb = HeartbeatMonitor(reader, writer, args.hb_interval_ms, args.hb_miss_count,
                          args.detect_on_close)
    log.now(f"heartbeat connection {fmt_addr(local)} -> {fmt_addr(peer)} (RSU-A); "
            f"1-byte heartbeat every {args.hb_interval_ms} ms (testbed addition)")
    hb.start()
    watcher = asyncio.ensure_future(_watch(hb, log, min(0.005, args.hb_interval_ms / 20000)))
    try:
        await asyncio.sleep(args.kill_delay_ms / 1000.0)
        if hb.failed.is_set() or hb.hb_replies == 0:
            print("ERROR: RSU-A failed before the stop or never answered a heartbeat", flush=True)
            return 1

        log.now("--- phase 2: RSU-A fails ----------------------------------------------------")
        t_kill = hb.send_kill()
        log.at(t_kill, "RSU-A stopped: CTRL_KILL sent (testbed-only control; RSU-A calls os._exit)")
        try:
            await asyncio.wait_for(hb.failed.wait(), cfg.detect_timeout_ms / 1000.0)
        except asyncio.TimeoutError:
            print("ERROR: no failure declared (is RSU-A running with --allow-kill?)", flush=True)
            return 1
        await asyncio.sleep(0)  # let the watcher print the last miss
        t_detect = hb.t_declared_ns - t_kill
        t_detect_hb = hb.t_declared_ns - hb.t_last_good_ns
        why = ("connection closed" if hb.cause == CAUSE_CLOSED
               else f"{hb.misses} heartbeats missed")
        log.at(hb.t_declared_ns, f"{why}, RSU-A declared failed   t_detect {ms(t_detect)} "
                                 f"(CTRL_KILL -> declared; {ms(t_detect_hb)} since last reply)")

        log.now("--- phase 3: switch to RSU-B -----------------------------------------------")
        log.now("switching to RSU-B")
        t0 = time.perf_counter_ns()
        entry_b = get_rsu(cfg, "B", client.state_dir)
        t_discover = time.perf_counter_ns() - t0
        log.now(f"RSU-B <ID_R, PU_R> from static beacon list (PU_R authenticity assumed)   "
                f"{ms(t_discover)}")
        sk_b, rec_b = await demo_handshake(client, log, "B", beacon=entry_b)
        t_total = client.t_sk_ns - t_kill
    finally:
        watcher.cancel()
        await hb.close()

    rule = "-" * 96
    print(rule)
    print(f"FAILOVER COMPLETE  RSU-A -> RSU-B   session key fingerprint {fingerprint(sk_b)}")
    print(f"  t_detect      {ms(t_detect):>12}   CTRL_KILL sent -> RSU-A declared failed")
    print(f"  t_discover    {ms(t_discover):>12}   RSU-B from static beacon list")
    print(f"  t_connect_b   {ms(rec_b['t_connect']):>12}   TCP connect to RSU-B")
    print(f"  t_handshake_b {ms(rec_b['t_total']):>12}   Step-1 start -> SK' (frames "
          f"{rec_b['tx_bytes']} B / {rec_b['rx_bytes']} B)")
    print(f"  t_total       {ms(t_total):>12}   CTRL_KILL sent -> SK' with RSU-B")
    print(CONSOLE_NOTE)
    print(rule, flush=True)
    return 0


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--demo", action="store_true", help="print every event (evidence mode)")
    ap.add_argument("--vehicle", type=int, default=0, help="vehicle index in state/keys.json")
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument("--state", default=str(DEFAULT_STATE_DIR))
    ap.add_argument("--hb-interval-ms", type=int, default=100)
    ap.add_argument("--hb-miss-count", type=int, default=3)
    ap.add_argument("--kill-delay-ms", type=int, default=1000,
                    help="heartbeating time before RSU-A is stopped")
    ap.add_argument("--detect-on-close", action="store_true",
                    help="best case: a closed TCP connection also declares failure")
    args = ap.parse_args(argv)
    raise SystemExit(asyncio.run(run(args)))


if __name__ == "__main__":
    main()
