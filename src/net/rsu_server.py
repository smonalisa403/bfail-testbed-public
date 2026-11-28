"""Asyncio TCP server for one RSU: receives MSG1, runs Sec. IV-D Steps 2–4, replies MSG2.

- Timestamps: T2 and "now" from ``time.time()`` (whole seconds, D7). S_I from ``secrets``.
- Per-handshake timings with ``time.perf_counter_ns`` (raw ns): t_decode, t_replay,
  t_step2 (includes the lookup, as in the paper's step), t_lookup (store lookup alone),
  t_step3, t_step4, t_encode.
- TESTBED: the credential store is local (dict or sqlite) and replaces the blockchain lookup.
- Replay cache keyed on (T1, M_D) — DECISIONS.md D1, TESTBED ADDITION, default OFF.
- Any ``BFailError`` is answered with an ERROR frame carrying the exception class name.
- ``sk_hook`` is a TEST-ONLY hook that receives (ID', SK). The CLI sets it only when the
  TEST-ONLY env var ``BFAIL_TEST_SK_FILE`` is set (tests/test_failover_local.py); otherwise
  SK is never logged or written. ``--demo`` (net/demo.py) also uses this hook, only to compute the
  printed fingerprint (first 8 hex of SHA-256(SK)); SK itself is not kept or printed.
- TESTBED ADDITIONS for failover (E3, not part of the paper's protocol):
  * 1-byte HEARTBEAT (0x10) is echoed back on the same connection;
  * 1-byte CTRL_KILL (0x7E) terminates the process immediately with ``os._exit`` — honoured
    ONLY when started with ``--allow-kill``; otherwise answered with an ERROR frame.
- Multi-worker (E4, DECISIONS.md D11): ``--workers W`` runs W worker processes, each with its own
  store copy. ``--listen shared`` (default): the parent binds ONE listening socket and passes it to
  every worker (``pass_fds``), so the kernel spreads accept() over the workers on macOS and Linux.
  ``--listen reuseport``: every worker binds the port itself with SO_REUSEPORT (spreads
  connections on Linux; on macOS see D11). ``--allow-kill`` requires W = 1.
- Testbed instrumentation per handshake row (not protocol): ``worker``, ``pid``, ``t_rx_abs`` /
  ``t_tx_abs`` (``perf_counter_ns`` when MSG1 was fully received / the reply was written; one
  system-wide monotonic clock per host) and ``cpu_rx_ns`` / ``cpu_tx_ns`` (``time.process_time_ns``
  at the same points), so CPU utilisation = Δcpu / Δwall over any window.
- Several handshakes per TCP connection are served in order (frames are read in a loop); rows
  carry ``conn`` (connection id in this worker) and ``conn_seq`` (index on it) — DECISIONS.md D15.
- With ``--csv PATH``: rows go to PATH (W = 1) or PATH_w<i>.csv (worker i); a process summary
  (pid, ``os.times()`` user/sys, ``process_time_ns``, ``perf_counter_ns``, UTC, counts at start and
  end) goes to the same name with suffix ``.json``.

Usage:  python -m net.rsu_server --rsu A|B [--store dict|sqlite] [--replay-cache] [--csv PATH]
                                 [--allow-kill] [--workers W] [--listen shared|reuseport] [--demo]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import secrets
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bfail import messages, params, protocol
from bfail.config import DEFAULT_STATE_DIR, Config, load_config
from bfail.entities import Msg1
from bfail.errors import BFailError, FramingError, ReplayDetected
from bfail.store import TimedStore, open_store

from .records import hs_id, write_csv
from .state import STORE_FILE, load_pu_ra, load_rsu

log = logging.getLogger("bfail.rsu")

SKHook = Callable[[bytes, bytes], None]

LISTEN_BACKLOG = 1024  # requested; the OS caps it (kern.ipc.somaxconn / net.core.somaxconn)
LISTEN_MODES = ("shared", "reuseport")


class ReplayCache:
    """D1 replay cache (TESTBED ADDITION, default OFF).

    A MSG1 whose (T1, M_D) was already seen within ΔT raises ReplayDetected.
    """

    def __init__(self, delta_t: int) -> None:
        self.delta_t = delta_t
        self._seen: dict[tuple[int, bytes], int] = {}

    def check(self, msg1: Msg1, now: int) -> None:
        self._purge(now)
        if (msg1.t1, msg1.m_d) in self._seen:
            raise ReplayDetected("MSG1 (T1, M_D) already seen within ΔT")

    def add(self, msg1: Msg1, now: int) -> None:
        self._purge(now)
        self._seen[(msg1.t1, msg1.m_d)] = msg1.t1 + self.delta_t

    def _purge(self, now: int) -> None:
        expired = [k for k, exp in self._seen.items() if exp < now]
        for k in expired:
            del self._seen[k]

    def __len__(self) -> int:
        return len(self._seen)


class RSUServer:
    def __init__(
        self,
        cfg: Config,
        rsu: str,
        state_dir: str | Path = DEFAULT_STATE_DIR,
        store_kind: str = "dict",
        replay_cache: bool | None = None,
        sk_hook: SKHook | None = None,
        allow_kill: bool = False,
        worker: int = 0,
    ) -> None:
        self.cfg = cfg
        self.worker = worker
        self.pid = os.getpid()
        self.connections = 0
        self.rsu_name = rsu.upper()
        self.state = load_rsu(state_dir, self.rsu_name)
        self.store_kind = store_kind
        self.store = TimedStore(open_store(store_kind, Path(state_dir) / STORE_FILE))
        self.delta_t = cfg.delta_t
        self.verify_record_sig = cfg.verify_record_sig
        self.pu_ra = load_pu_ra(state_dir) if self.verify_record_sig else None
        use_cache = cfg.replay_cache if replay_cache is None else replay_cache
        self.replay: ReplayCache | None = ReplayCache(self.delta_t) if use_cache else None
        self.sk_hook = sk_hook  # TEST-ONLY
        self.allow_kill = allow_kill  # TESTBED-ONLY (E3): honour CTRL_KILL
        self.hb_replies = 0
        self.records: list[dict[str, Any]] = []
        self._server: asyncio.AbstractServer | None = None
        self.host = ""
        self.port = 0

    # --- lifecycle -------------------------------------------------------------------------------

    async def start(
        self,
        host: str | None = None,
        port: int | None = None,
        sock: socket.socket | None = None,
        reuse_port: bool = False,
    ) -> None:
        """Listen on host:port (config default), or on an already-bound listening ``sock`` (D11)."""
        if sock is not None:
            self._server = await asyncio.start_server(self._handle, sock=sock)
        else:
            ep = self.cfg.rsu(self.rsu_name)
            h = ep.host if host is None else host
            p = ep.port if port is None else port
            self._server = await asyncio.start_server(
                self._handle, h, p, backlog=LISTEN_BACKLOG, reuse_port=reuse_port or None
            )
        name = self._server.sockets[0].getsockname()
        self.host, self.port = name[0], int(name[1])
        log.info(
            "RSU-%s worker %d listening on %s:%d (store=%s, replay_cache=%s, ΔT=%ds)",
            self.rsu_name,
            self.worker,
            self.host,
            self.port,
            self.store_kind,
            "ON [testbed addition D1]" if self.replay else "off",
            self.delta_t,
        )

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        self.store.inner.close()

    # --- connection handling ---------------------------------------------------------------------

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        conn_id = self.connections  # D15: rows carry the connection id and their index on it
        conn_seq = 0
        self.connections += 1
        try:
            while True:
                try:
                    first = (await reader.readexactly(1))[0]
                    if first == messages.HEARTBEAT:  # TESTBED ADDITION: echo heartbeat
                        writer.write(bytes([messages.HEARTBEAT]))
                        await writer.drain()
                        self.hb_replies += 1
                        continue
                    if first == messages.CTRL_KILL:  # TESTBED-ONLY kill control (E3 / D6)
                        if self.allow_kill:
                            os._exit(0)
                        writer.write(
                            messages.frame(messages.ERROR, messages.encode_error("KillNotAllowed"))
                        )
                        await writer.drain()
                        continue
                    msg_type, body, rx_len = await messages.read_frame_rest(reader, first)
                    t_rx_abs = time.perf_counter_ns()
                    cpu_rx = time.process_time_ns()
                except asyncio.IncompleteReadError:
                    break
                except FramingError as exc:
                    writer.write(
                        messages.frame(messages.ERROR, messages.encode_error(type(exc).__name__))
                    )
                    await writer.drain()
                    break
                reply = self.process(msg_type, body, rx_len, t_rx_abs=t_rx_abs, cpu_rx=cpu_rx)
                writer.write(reply)
                await writer.drain()
                rec = self.records[-1]  # process() always appends exactly one row
                rec["t_tx_abs"] = time.perf_counter_ns()
                rec["cpu_tx_ns"] = time.process_time_ns()
                rec["conn"], rec["conn_seq"] = conn_id, conn_seq
                conn_seq += 1
        except ConnectionError as exc:
            log.debug("connection from %s dropped: %s", peer, exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass

    def process(
        self,
        msg_type: int,
        body: bytes,
        rx_len: int,
        t_rx_abs: int | None = None,
        cpu_rx: int | None = None,
    ) -> bytes:
        """Run Steps 2–4 on one received frame; return the reply frame (MSG2 or ERROR).

        ``t_rx_abs`` / ``cpu_rx``: perf_counter_ns / process_time_ns when the frame was fully
        received (testbed instrumentation); taken here if not given. ``t_tx_abs`` / ``cpu_tx_ns``
        are filled in by the connection handler after the reply is written (0 if never written).
        """
        pc = time.perf_counter_ns
        rec: dict[str, Any] = {
            "seq": len(self.records),
            "hs_id": "",
            "worker": self.worker,
            "pid": self.pid,
            "rsu": self.rsu_name,
            "store": self.store_kind,
            "replay_cache": int(self.replay is not None),
            "outcome": "ok",
            "error": "",
            "rx_bytes": rx_len,
            "tx_bytes": 0,
            "t_decode": 0,
            "t_replay": 0,
            "t_step2": 0,
            "t_lookup": 0,
            "t_step3": 0,
            "t_step4": 0,
            "t_encode": 0,
            "t_rx_abs": pc() if t_rx_abs is None else t_rx_abs,
            "t_tx_abs": 0,
            "cpu_rx_ns": time.process_time_ns() if cpu_rx is None else cpu_rx,
            "cpu_tx_ns": 0,
            "conn": -1,  # D15: connection id within this worker / index on it (set by _handle)
            "conn_seq": -1,
        }
        try:
            if msg_type != messages.MSG1:
                raise FramingError(f"expected MSG1, got type 0x{msg_type:02x}")
            t0 = pc()
            msg1 = messages.decode_msg1(body)
            t1 = pc()
            rec["t_decode"] = t1 - t0
            rec["hs_id"] = hs_id(msg1.m_d)

            now = int(time.time())
            if self.replay is not None:
                t0 = pc()
                self.replay.check(msg1, now)
                rec["t_replay"] = pc() - t0

            self.store.last_ns = 0
            t0 = pc()
            st = protocol.rsu_step2(
                self.state,
                msg1,
                now,
                self.delta_t,
                self.store,
                verify_record_sig=self.verify_record_sig,
                pu_ra=self.pu_ra,
            )
            t1 = pc()
            rec["t_step2"] = t1 - t0
            rec["t_lookup"] = self.store.last_ns

            t0 = pc()
            st = protocol.rsu_step3(self.state, msg1, st)
            rec["t_step3"] = pc() - t0
            if self.replay is not None:
                self.replay.add(msg1, now)

            s_i = secrets.randbelow(params.q - 1) + 1
            t2 = int(time.time())
            t0 = pc()
            msg2, sk = protocol.rsu_step4(self.state, st, s_i, t2)
            rec["t_step4"] = pc() - t0

            t0 = pc()
            reply = messages.frame(messages.MSG2, messages.encode_msg2(msg2))
            rec["t_encode"] = pc() - t0
            if self.sk_hook is not None:
                self.sk_hook(st.id_v, sk)  # TEST-ONLY
        except BFailError as exc:
            name = type(exc).__name__
            rec["outcome"] = "error"
            rec["error"] = name
            log.info("handshake %d rejected: %s (%s)", rec["seq"], name, exc)
            reply = messages.frame(messages.ERROR, messages.encode_error(name))
        rec["tx_bytes"] = len(reply)
        self.records.append(rec)
        return reply


def worker_csv_path(csv: str | Path, worker: int | None) -> Path:
    """CSV of one worker: PATH itself for a single-process server, else PATH_w<i>.csv."""
    p = Path(csv)
    return p if worker is None else p.with_name(f"{p.stem}_w{worker}{p.suffix}")


def proc_snapshot() -> dict[str, Any]:
    """Process CPU and clock readings (testbed instrumentation for CPU utilisation)."""
    t = os.times()
    return {
        "utc": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "perf_counter_ns": time.perf_counter_ns(),
        "process_time_ns": time.process_time_ns(),
        "os_times_user_s": t.user,
        "os_times_system_s": t.system,
    }


def _write_summary(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1))


async def _serve(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    sk_hook: SKHook | None = None
    sk_file = os.environ.get("BFAIL_TEST_SK_FILE")  # TEST-ONLY (tests/test_failover_local.py)
    if sk_file:

        def sk_hook(id_v: bytes, sk: bytes) -> None:
            with open(sk_file, "a") as f:
                f.write(f"{id_v.hex()} {sk.hex()}\n")

    server_cls: type[RSUServer] = RSUServer
    if args.demo:  # evidence mode: console lines only, measured code unchanged (net/demo.py)
        from .demo import DemoLog, DemoRSUServer

        DemoLog(f"RSU-{args.rsu.upper()}").banner(f"RSU-{args.rsu.upper()} server", cfg)
        server_cls = DemoRSUServer
    server = server_cls(
        cfg,
        args.rsu,
        args.state,
        store_kind=args.store,
        replay_cache=True if args.replay_cache else None,
        sk_hook=sk_hook,
        allow_kill=args.allow_kill,
        worker=0 if args.worker_index is None else args.worker_index,
    )
    start = proc_snapshot()  # after the store is loaded: the store build is not in the window
    if args.inherit_fd is not None:
        sock = socket.socket(fileno=args.inherit_fd)
        await server.start(sock=sock)
    else:
        await server.start(
            host=args.host, port=args.port, reuse_port=args.worker_index is not None
        )
    wtag = "" if args.worker_index is None else f" worker {args.worker_index}"
    print(
        f"RSU-{server.rsu_name}{wtag} on {server.host}:{server.port} (pid {server.pid})  "
        f"config sha256={cfg.sha256[:12]}"
        + ("  [TESTBED-ONLY: --allow-kill]" if args.allow_kill else ""),
        flush=True,
    )
    print("TESTBED: local credential store replaces the blockchain lookup. Ctrl-C to stop.")
    summary: dict[str, Any] = {
        "rsu": server.rsu_name,
        "worker": server.worker,
        "workers": args.workers,
        "listen": args.listen if args.workers > 1 else "single",
        "pid": server.pid,
        "store": args.store,
        "start": start,
        "end": None,
    }
    csv_path = worker_csv_path(args.csv, args.worker_index) if args.csv else None
    if csv_path is not None:
        _write_summary(csv_path.with_suffix(".json"), summary)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # pragma: no cover (non-Unix)
            pass
    await stop.wait()
    end = proc_snapshot()
    await server.close()
    ok = sum(1 for r in server.records if r["outcome"] == "ok")
    print(f"\nRSU-{server.rsu_name}{wtag} stopped: {ok} ok / {len(server.records)} handshakes")
    if csv_path is not None:
        write_csv(csv_path, server.records)
        summary.update(
            end=end,
            handshakes_ok=ok,
            handshakes_error=len(server.records) - ok,
            connections=server.connections,
            heartbeat_replies=server.hb_replies,
            csv=csv_path.name,
        )
        _write_summary(csv_path.with_suffix(".json"), summary)
        print(f"wrote {csv_path}")


def _bind_shared(host: str, port: int) -> socket.socket:
    """One listening socket for all workers (D11); inheritable so it survives exec."""
    family = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][0]
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(LISTEN_BACKLOG)
    sock.set_inheritable(True)
    return sock


def _supervise(args: argparse.Namespace, argv: list[str]) -> None:
    """Start W worker processes; on SIGINT/SIGTERM stop them (each writes its own CSV/summary)."""
    cfg = load_config(args.config)
    ep = cfg.rsu(args.rsu)
    host = ep.host if args.host is None else args.host
    port = ep.port if args.port is None else args.port
    base = [sys.executable, "-m", "net.rsu_server", *argv]
    sock: socket.socket | None = None
    procs: list[subprocess.Popen[bytes]] = []

    def _term(signum: int, frame: Any) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _term)
    try:
        if args.listen == "shared":
            sock = _bind_shared(host, port)
            port = int(sock.getsockname()[1])
            fd = sock.fileno()
            for i in range(args.workers):
                cmd = base + ["--worker-index", str(i), "--inherit-fd", str(fd)]
                procs.append(subprocess.Popen(cmd, pass_fds=(fd,)))
        else:
            if port == 0:
                raise SystemExit("--listen reuseport needs a fixed port")
            for i in range(args.workers):
                procs.append(
                    subprocess.Popen(
                        base + ["--worker-index", str(i), "--host", host, "--port", str(port)]
                    )
                )
        print(
            f"RSU-{args.rsu.upper()} supervisor (pid {os.getpid()}): {args.workers} workers, "
            f"listen={args.listen}, {host}:{port}",
            flush=True,
        )
        while True:
            for p in procs:
                if p.poll() is not None:
                    raise SystemExit(f"worker pid {p.pid} exited unexpectedly ({p.returncode})")
            time.sleep(0.05)
    except KeyboardInterrupt:
        pass
    finally:
        for p in procs:
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
        for p in procs:
            try:
                p.wait(timeout=30)
            except subprocess.TimeoutExpired:
                p.kill()
        if sock is not None:
            sock.close()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--rsu", required=True, choices=["A", "B", "a", "b"])
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument("--state", default=str(DEFAULT_STATE_DIR))
    ap.add_argument("--store", default="dict", choices=["dict", "sqlite"])
    ap.add_argument(
        "--replay-cache",
        action="store_true",
        help="enable D1 replay cache (testbed addition; default off)",
    )
    ap.add_argument("--host", default=None, help="override config host")
    ap.add_argument("--port", type=int, default=None, help="override config port")
    ap.add_argument("--csv", default=None, help="write per-handshake timings (ns) on shutdown")
    ap.add_argument(
        "--allow-kill",
        action="store_true",
        help="TESTBED-ONLY (E3): terminate immediately on a CTRL_KILL control byte",
    )
    ap.add_argument(
        "--workers", type=int, default=1, help="worker processes sharing the port (E4, D11)"
    )
    ap.add_argument(
        "--listen",
        default="shared",
        choices=LISTEN_MODES,
        help="W>1: shared = one inherited listening socket (default); reuseport = SO_REUSEPORT",
    )
    ap.add_argument("--worker-index", type=int, default=None, help=argparse.SUPPRESS)
    ap.add_argument("--inherit-fd", type=int, default=None, help=argparse.SUPPRESS)
    ap.add_argument(
        "--demo",
        action="store_true",
        help="evidence mode for figures: timestamped per-step console lines (net/demo.py); "
        "never prints keys, PINs or SK",
    )
    ap.add_argument("-v", "--verbose", action="store_true")
    raw = list(sys.argv[1:] if argv is None else argv)
    args = ap.parse_args(raw)
    if args.workers < 1:
        ap.error("--workers must be >= 1")
    if args.allow_kill and args.workers > 1:
        ap.error("--allow-kill needs --workers 1 (CTRL_KILL would end only one worker)")
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    if args.workers > 1 and args.worker_index is None:
        _supervise(args, raw)
    else:
        asyncio.run(_serve(args))


if __name__ == "__main__":
    main()
