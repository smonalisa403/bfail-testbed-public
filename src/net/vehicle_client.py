"""Vehicle (OBU) client: OBU login (Sec. IV-C), then failover handshake Steps 1 and 5 (Sec. IV-D).

- R_J from ``secrets``; T1 and "now" from ``time.time()`` (whole seconds, D7).
- PU_R of the target RSU from the beacon (static list; TESTBED ASSUMPTION: PU_R authentic).
- Per-handshake timings with ``time.perf_counter_ns`` (raw ns, same-machine clock only):
  t_login, t_connect (TCP connect, not part of t_total), t_step1, t_encode, t_rtt (MSG1 sent → MSG2
  fully received), t_decode, t_step5, t_total (start of Step-1 → SK'
  established; docs/METHODOLOGY.md, E2).
- OBU holds PU_V and σ_V besides ⟨PID_V, M_V, N_V, O_V⟩ — TESTBED ASSUMPTION (D4).

Usage:  python -m net.vehicle_client --rsu A|B [--vehicle 0] [-n 20] [--csv PATH] [--demo]
"""

from __future__ import annotations

import argparse
import asyncio
import secrets
import statistics
import time
from pathlib import Path
from typing import Any

from bfail import messages, params, protocol
from bfail.config import DEFAULT_STATE_DIR, Config, load_config
from bfail.entities import OBUState, VehicleSession
from bfail.errors import FramingError, RemoteError

from .beacon import BeaconEntry, get_rsu
from .records import hs_id, write_csv
from .state import load_vehicle


class VehicleClient:
    def __init__(
        self,
        cfg: Config,
        vehicle_index: int = 0,
        state_dir: str | Path = DEFAULT_STATE_DIR,
        creds: tuple[bytes, str, OBUState] | None = None,
    ) -> None:
        """``creds``: (ID_V, PIN, OBU state) already loaded (``state.load_vehicles``); else read."""
        self.cfg = cfg
        self.index = vehicle_index
        self.state_dir = state_dir
        self.id_v, self.pin, self.obu = (
            load_vehicle(state_dir, vehicle_index) if creds is None else creds
        )
        self.session: VehicleSession | None = None
        self.t_login = 0
        self.t_sk_ns = 0

    def login(self) -> int:
        """Sec. IV-C OBU login; returns t_login in ns. Raises LoginFailed on a wrong ID/PIN."""
        t0 = time.perf_counter_ns()
        self.session = protocol.obu_login(self.obu, self.id_v, self.pin)
        self.t_login = time.perf_counter_ns() - t0
        return self.t_login

    async def handshake(
        self,
        rsu: str,
        host: str | None = None,
        port: int | None = None,
        beacon: BeaconEntry | None = None,
    ) -> tuple[bytes, dict[str, Any]]:
        """One failover authentication with RSU "A"/"B" over a fresh TCP connection.

        ``beacon``: ⟨RSU id, PU_R⟩ already discovered by the caller (so discovery can be timed
        separately, E3); if None it is read here via ``get_rsu``.
        Returns (SK', timing record). Raises ``RemoteError`` if the RSU answers with ERROR.
        """
        if self.session is None:
            raise RuntimeError("login() first")
        pc = time.perf_counter_ns
        ep = self.cfg.rsu(rsu)
        h = ep.host if host is None else host
        p = ep.port if port is None else port
        if beacon is None:
            beacon = get_rsu(self.cfg, rsu, self.state_dir)

        t0 = pc()
        reader, writer = await asyncio.open_connection(h, p)
        t_connect = pc() - t0
        try:
            sk, rec = await self.handshake_on(reader, writer, rsu, beacon)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass
        rec["t_connect"] = t_connect
        return sk, rec

    async def handshake_on(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        rsu: str,
        beacon: BeaconEntry,
    ) -> tuple[bytes, dict[str, Any]]:
        """One failover authentication on an already open connection (Steps 1 and 5).

        ``handshake`` uses it on a fresh connection (every MEASURED handshake). Background / load
        traffic (DECISIONS.md D15) uses it to run several handshakes on one persistent connection;
        the RSU serves frames on a connection in a loop. ``t_connect`` is 0 here (no connect).
        """
        if self.session is None:
            raise RuntimeError("login() first")
        pc = time.perf_counter_ns
        r_j = secrets.randbelow(params.q - 1) + 1
        t1 = int(time.time())

        t_start = pc()
        msg1, vst = protocol.vehicle_step1(self.session, beacon.pu_r_enc, r_j, t1)
        a = pc()
        out = messages.frame(messages.MSG1, messages.encode_msg1(msg1))
        b = pc()
        writer.write(out)
        await writer.drain()
        msg_type, body, rx_len = await messages.read_frame(reader)
        c = pc()
        if msg_type == messages.ERROR:
            raise RemoteError(messages.decode_error(body))
        if msg_type != messages.MSG2:
            raise FramingError(f"expected MSG2, got type 0x{msg_type:02x}")
        msg2 = messages.decode_msg2(body)
        d = pc()
        sk = protocol.vehicle_step5(vst, msg2, int(time.time()), self.cfg.delta_t)
        e = pc()
        self.t_sk_ns = e  # absolute perf_counter_ns at SK' (same-clock differences only, E3)

        rec = {
            "hs_id": hs_id(msg1.m_d),
            "rsu": rsu.upper(),
            "vehicle": self.index,
            "tx_bytes": len(out),
            "rx_bytes": rx_len,
            "t_login": self.t_login,
            "t_connect": 0,
            "t_step1": a - t_start,
            "t_encode": b - a,
            "t_rtt": c - b,
            "t_decode": d - c,
            "t_step5": e - d,
            "t_total": e - t_start,
        }
        return sk, rec


async def _run_demo(args: argparse.Namespace, cfg: Config) -> None:
    """``--demo`` evidence mode (Fig. B): timestamped lines; never prints keys, PIN, ID or SK."""
    from .demo import CONSOLE_NOTE, DemoLog, demo_handshake, demo_login

    log = DemoLog("OBU")
    log.banner(f"vehicle {args.vehicle} -> RSU-{args.rsu.upper()} handshake", cfg)
    client = VehicleClient(cfg, args.vehicle, args.state)
    demo_login(client, log)
    for _ in range(args.n):
        try:
            await demo_handshake(client, log, args.rsu, host=args.host, port=args.port)
        except RemoteError as exc:
            log.now(f"handshake REJECTED by RSU-{args.rsu.upper()}: {exc.name}")
    print(CONSOLE_NOTE)


async def _run(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    if args.demo:
        await _run_demo(args, cfg)
        return
    client = VehicleClient(cfg, args.vehicle, args.state)
    t_login = client.login()
    print(
        f"vehicle {args.vehicle}: login ok ({t_login / 1e6:.3f} ms)  "
        f"config sha256={cfg.sha256[:12]}"
    )
    rows = []
    for i in range(args.n):
        try:
            sk, rec = await client.handshake(args.rsu, host=args.host, port=args.port)
        except RemoteError as exc:
            print(f"#{i:4d} REJECTED by RSU-{args.rsu.upper()}: {exc.name}")
            continue
        rows.append(rec)
        print(
            f"#{i:4d} SK'={sk.hex()[:12]}…  step1={rec['t_step1'] / 1e6:7.3f} ms  "
            f"rtt={rec['t_rtt'] / 1e6:7.3f} ms  step5={rec['t_step5'] / 1e6:7.3f} ms  "
            f"total={rec['t_total'] / 1e6:7.3f} ms  frames {rec['tx_bytes']}/{rec['rx_bytes']} B"
        )
    if rows:
        med = statistics.median(r["t_total"] for r in rows) / 1e6
        print(
            f"\n{len(rows)}/{args.n} ok; console median t_total = {med:.3f} ms "
            "(console only — paper numbers come from analysis/)"
        )
    print(
        "TESTBED: local credential store replaces the blockchain lookup; "
        "OBU stores PU_V, σ_V (assumption D4); PU_R authenticity assumed (static beacon)."
    )
    if args.csv:
        write_csv(args.csv, rows)
        print(f"wrote {args.csv}")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--rsu", required=True, choices=["A", "B", "a", "b"])
    ap.add_argument("--vehicle", type=int, default=0, help="vehicle index in state/keys.json")
    ap.add_argument("-n", type=int, default=1, help="number of handshakes")
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument("--state", default=str(DEFAULT_STATE_DIR))
    ap.add_argument("--host", default=None, help="override config host")
    ap.add_argument("--port", type=int, default=None, help="override config port")
    ap.add_argument("--csv", default=None, help="write per-handshake timings (ns)")
    ap.add_argument(
        "--demo",
        action="store_true",
        help="evidence mode for figures: timestamped per-step lines (net/demo.py); "
        "never prints keys, PIN or SK",
    )
    args = ap.parse_args(argv)
    if args.demo and args.csv:
        ap.error("--demo is console-only; run without --demo to write a CSV")
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()
