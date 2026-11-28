"""Evidence mode (``--demo``) for the paper's testbed figures — console output only.

Human-readable, timestamped lines for screenshots (Fig. B handshake, Fig. C failover). Nothing here
is a measurement: paper numbers come only from ``bench/`` raw CSVs via ``analysis/``.

Measurement code paths are NOT changed by this module:
- ``RSUServer.process`` / ``_handle`` and ``VehicleClient.handshake`` run unmodified. The RSU side
  is a subclass (``DemoRSUServer``) that only wraps them; the vehicle side calls the unmodified
  ``handshake`` and afterwards rebuilds each event's time from the record's own ``perf_counter_ns``
  durations, so printing never falls inside a timed interval.
- RSU lines for a handshake are scheduled with ``loop.call_soon`` and so are printed after MSG2 has
  been written.
- The local/peer address of the vehicle's connection is read by ``capture_connections``, which
  wraps ``asyncio.open_connection`` only inside the demo process while a demo handshake runs.

Secrets are never printed: no private key, PIN, ID_V/ID', R_J, S_I, SK or SK'. The only key-derived
value shown is the fingerprint = first 8 hex digits of SHA-256(SK), so the vehicle's and the RSU's
lines can be matched in a figure.

TESTBED: local credential store replaces the blockchain lookup; heartbeat, CTRL_KILL and the static
beacon list are testbed additions; OBU stores PU_V/σ_V (assumption D4).
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import hashlib
import platform
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bfail import messages
from bfail.config import Config

from .beacon import BeaconEntry
from .rsu_server import RSUServer
from .vehicle_client import VehicleClient

REPO = Path(__file__).resolve().parents[2]

TESTBED_NOTE = (
    "TESTBED: local credential store replaces the Hyperledger Fabric lookup; heartbeat, CTRL_KILL "
    "and static beacon list are testbed additions; OBU stores PU_V/σ_V (assumption D4)."
)
CONSOLE_NOTE = (
    "Console values are for the figure only; paper numbers come from bench/ raw CSVs via analysis/."
)


# --- small helpers -------------------------------------------------------------------------------


def fingerprint(sk: bytes) -> str:
    """Key fingerprint shown in demo output: first 8 hex digits of SHA-256(SK). Never SK itself."""
    return hashlib.sha256(sk).hexdigest()[:8]


def git_commit() -> str:
    """``<full commit hash>`` plus ``(clean)`` / ``(+uncommitted changes)``; works without git."""
    try:
        head = subprocess.run(
            ["git", "-C", str(REPO), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=5, check=True,
        ).stdout.strip()
        dirty = subprocess.run(
            ["git", "-C", str(REPO), "status", "--porcelain", "--untracked-files=no"],
            capture_output=True, text=True, timeout=5, check=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown (not a git checkout or git unavailable)"
    return f"{head} {'(+uncommitted changes)' if dirty else '(clean)'}"


def fmt_addr(addr: Any) -> str:
    """'ip:port' for an IPv4/IPv6 socket address tuple."""
    if isinstance(addr, (tuple, list)) and len(addr) >= 2:
        host = str(addr[0])
        return f"[{host}]:{addr[1]}" if ":" in host else f"{host}:{addr[1]}"
    return str(addr)


def ms(ns: int) -> str:
    return f"{ns / 1e6:.3f} ms"


class DemoLog:
    """Prints ``HH:MM:SS.mmm  ROLE   message`` lines (UTC).

    Times are given as ``time.perf_counter_ns`` values and mapped to UTC wall time through one
    anchor taken at start-up, so lines printed after an event still carry the event's own time.
    """

    def __init__(self, role: str) -> None:
        self.role = role
        self._wall0 = time.time_ns()
        self._pc0 = time.perf_counter_ns()

    def wall(self, pc_ns: int) -> datetime:
        return datetime.fromtimestamp((self._wall0 + pc_ns - self._pc0) / 1e9, tz=timezone.utc)

    def at(self, pc_ns: int, msg: str) -> None:
        ts = self.wall(pc_ns).strftime("%H:%M:%S.%f")[:-3]
        print(f"{ts}  {self.role:<6} {msg}", flush=True)

    def now(self, msg: str) -> None:
        self.at(time.perf_counter_ns(), msg)

    def banner(self, title: str, cfg: Config) -> None:
        """Header printed at the start of every demo (git commit first, as required)."""
        rule = "=" * 96
        print(rule)
        print(f"B-FAIL testbed — {title}  [--demo evidence mode]")
        print(f"git commit : {git_commit()}")
        print(f"date (UTC) : {self.wall(time.perf_counter_ns()).isoformat(timespec='seconds')}")
        print(f"host       : {socket.gethostname()}  ({platform.system()} {platform.machine()}, "
              f"Python {platform.python_version()})")
        print(f"config     : sha256={cfg.sha256[:12]}  ΔT={cfg.delta_t}s")
        print(TESTBED_NOTE)
        print("Times are UTC (HH:MM:SS.mmm). Secrets are never printed; "
              "fingerprint = first 8 hex of SHA-256(SK).")
        print(rule, flush=True)


@contextlib.contextmanager
def capture_connections() -> Iterator[list[tuple[Any, Any]]]:
    """Record (local, peer) of every ``asyncio.open_connection`` made inside the block.

    DEMO ONLY: wraps ``asyncio.open_connection`` for this process while the block runs and
    restores it afterwards. Never used by bench/ or tests of measured paths.
    """
    original = asyncio.open_connection
    seen: list[tuple[Any, Any]] = []

    async def wrapped(*args: Any, **kwargs: Any) -> Any:
        reader, writer = await original(*args, **kwargs)
        seen.append((writer.get_extra_info("sockname"), writer.get_extra_info("peername")))
        return reader, writer

    asyncio.open_connection = wrapped  # type: ignore[assignment]
    try:
        yield seen
    finally:
        asyncio.open_connection = original  # type: ignore[assignment]


# --- vehicle side --------------------------------------------------------------------------------


def demo_login(client: VehicleClient, log: DemoLog) -> None:
    """Sec. IV-C OBU login via the unmodified ``VehicleClient.login``; prints no ID or PIN."""
    t_login = client.login()
    log.now(f"OBU login ok (Sec. IV-C, ID_V+PIN entered locally, not shown)   {ms(t_login)}")


async def demo_handshake(
    client: VehicleClient,
    log: DemoLog,
    rsu: str,
    host: str | None = None,
    port: int | None = None,
    beacon: BeaconEntry | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Run the unmodified ``VehicleClient.handshake`` and print its events afterwards.

    Event times are rebuilt from the record: ``client.t_sk_ns`` is the absolute perf_counter_ns at
    SK', and Step-1 start = t_sk − t_total;
    t_step1 + t_encode + t_rtt + t_decode + t_step5 = t_total.
    """
    name = f"RSU-{rsu.upper()}"
    with capture_connections() as conns:
        t_call = time.perf_counter_ns()
        sk, rec = await client.handshake(rsu, host=host, port=port, beacon=beacon)
    local, peer = conns[-1] if conns else ("?", "?")
    t_sk = client.t_sk_ns
    t0 = t_sk - rec["t_total"]
    t_sent = t0 + rec["t_step1"] + rec["t_encode"]
    t_recv = t_sent + rec["t_rtt"]
    log.at(t_call, f"TCP connect {fmt_addr(local)} -> {fmt_addr(peer)} ({name})   "
                   f"{ms(rec['t_connect'])}")
    log.at(t0 + rec["t_step1"], f"Step-1 done: X, Y, TID, M_A..M_D, SIGN_V   {ms(rec['t_step1'])}")
    log.at(t_sent, f"-> MSG1 sent to {name}: frame {rec['tx_bytes']} B "
                   f"(186 B body + 3 B header)")
    log.at(t_recv, f"<- MSG2 received from {name}: frame {rec['rx_bytes']} B "
                   f"(133 B body + 3 B header)   RTT {ms(rec['t_rtt'])}")
    log.at(t_sk, f"Step-5 done: T2 fresh, M_F ok, SIGN_R ok — {name} authenticated   "
                 f"{ms(rec['t_step5'])}")
    log.at(t_sk, f"session key established with {name}: fingerprint {fingerprint(sk)}   "
                 f"t_total {ms(rec['t_total'])} (Step-1 start -> SK')")
    return sk, rec


# --- RSU side ------------------------------------------------------------------------------------


@dataclass
class _Conn:
    local: str
    peer: str
    heartbeats: int = 0
    lines: list[str] = field(default_factory=list)


_CONN: contextvars.ContextVar[_Conn | None] = contextvars.ContextVar("demo_conn", default=None)


class _TapReader:
    """Pass-through StreamReader that notices heartbeat / CTRL_KILL bytes (demo printing only).

    Tracks the framing state (type byte → 2-byte length → body) so that only type bytes are
    inspected; data is returned unchanged.
    """

    def __init__(self, inner: asyncio.StreamReader, server: DemoRSUServer, conn: _Conn) -> None:
        self._inner = inner
        self._server = server
        self._conn = conn
        self._state = "type"

    async def readexactly(self, n: int) -> bytes:
        data = await self._inner.readexactly(n)
        if self._state == "type":
            b = data[0]
            if b == messages.HEARTBEAT:
                self._server.demo_heartbeat(self._conn)
            elif b == messages.CTRL_KILL:
                self._server.demo_kill(self._conn)
            elif b in messages.TYPES:
                self._state = "length"
        elif self._state == "length":
            self._state = "body"
        else:
            self._state = "type"
        return data


class DemoRSUServer(RSUServer):
    """RSUServer with ``--demo`` console lines. Protocol and timing code are inherited unchanged."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.log = DemoLog(f"RSU-{self.rsu_name}")
        self._fp = ""
        inner_hook = self.sk_hook  # keep the TEST-ONLY hook working if it is also set

        def fp_hook(id_v: bytes, sk: bytes) -> None:
            self._fp = fingerprint(sk)  # only the fingerprint is kept; ID' and SK are not
            if inner_hook is not None:
                inner_hook(id_v, sk)

        self.sk_hook = fp_hook

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = _Conn(fmt_addr(writer.get_extra_info("sockname")),
                     fmt_addr(writer.get_extra_info("peername")))
        _CONN.set(conn)  # each connection handler runs in its own task/context
        self.log.now(f"connection accepted: {conn.local} <- {conn.peer}")
        try:
            await super()._handle(_TapReader(reader, self, conn), writer)  # type: ignore[arg-type]
        finally:
            extra = f" ({conn.heartbeats} heartbeats echoed)" if conn.heartbeats else ""
            self.log.now(f"connection closed: {conn.peer}{extra}")

    def demo_heartbeat(self, conn: _Conn) -> None:
        conn.heartbeats += 1
        if conn.heartbeats == 1:
            self.log.now(f"heartbeat channel from {conn.peer}: echoing 1-byte heartbeats "
                         "(testbed addition)")

    def demo_kill(self, conn: _Conn) -> None:
        if self.allow_kill:
            self.log.now(f"CTRL_KILL from {conn.peer} after {conn.heartbeats} heartbeats -> "
                         f"RSU-{self.rsu_name} exits now (os._exit; simulated failure, "
                         "testbed-only)")
            sys.stdout.flush()

    def process(
        self,
        msg_type: int,
        body: bytes,
        rx_len: int,
        t_rx_abs: int | None = None,
        cpu_rx: int | None = None,
    ) -> bytes:
        self._fp = ""
        reply = super().process(msg_type, body, rx_len, t_rx_abs=t_rx_abs, cpu_rx=cpu_rx)
        rec, fp = self.records[-1], self._fp
        conn = _CONN.get()
        peer = conn.peer if conn else "?"
        try:  # print after the reply has been written (next loop iteration)
            asyncio.get_running_loop().call_soon(self._emit, rec, fp, peer)
        except RuntimeError:
            self._emit(rec, fp, peer)
        return reply

    def _emit(self, rec: dict[str, Any], fp: str, peer: str) -> None:
        log, t = self.log, rec["t_rx_abs"]
        log.at(t, f"<- MSG1 received from {peer}: frame {rec['rx_bytes']} B")
        if rec["outcome"] != "ok":
            log.at(t, f"-> ERROR sent: handshake rejected ({rec['error']}), frame "
                      f"{rec['tx_bytes']} B")
            return
        t += rec["t_decode"] + rec["t_replay"] + rec["t_step2"]
        log.at(t, f"Step-2 done: T1 fresh, X', ID', store lookup ok   {ms(rec['t_step2'])} "
                  f"(local store lookup {ms(rec['t_lookup'])})")
        t += rec["t_step3"]
        log.at(t, f"Step-3 done: M_D ok, SIGN_V ok — vehicle authenticated   "
                  f"{ms(rec['t_step3'])}")
        t += rec["t_step4"]
        log.at(t, f"Step-4 done: Z, M_E, M_F, SK, SIGN_R   {ms(rec['t_step4'])}")
        t_tx = rec["t_tx_abs"] or (t + rec["t_encode"])
        log.at(t_tx, f"-> MSG2 sent to {peer}: frame {rec['tx_bytes']} B")
        log.at(t_tx, f"session key established: fingerprint {fp}   "
                     f"RSU processing {ms(t_tx - rec['t_rx_abs'])} (MSG1 received -> MSG2 sent)")
