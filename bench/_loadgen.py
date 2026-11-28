"""Load-generator process pool and RSU-row accounting shared by E4a (storm) and E4c (throughput).

Pool: P ``multiprocessing`` processes (start method "spawn", same on macOS and Linux), each driven
by commands over its own Pipe; every process runs its simulated vehicles as asyncio tasks
(DECISIONS.md D7). A command is sent to all processes and every reply is awaited, so each command
is a barrier. An exception inside a process is sent back and re-raised here (no silent hang).

RSU rows: the RSU worker CSVs written by ``net.rsu_server`` (``--csv``) carry per-row
``t_rx_abs`` / ``t_tx_abs`` (perf_counter_ns) and ``cpu_rx_ns`` / ``cpu_tx_ns`` (process_time_ns).
CPU utilisation of a worker over a set of rows = (last cpu_tx − first cpu_rx) / (last t_tx − first
t_rx), i.e. from the first MSG1 fully received to the last reply written (RSU host clock only).
"""

from __future__ import annotations

import csv
import multiprocessing as mp
import traceback
from collections.abc import Callable, Sequence
from multiprocessing.connection import Connection
from pathlib import Path
from typing import Any

START_METHOD = "spawn"

Handler = Callable[[str, Any], Any]


def child_loop(conn: Connection, make_handler: Callable[..., Handler], *args: Any) -> None:
    """Body of a pool process: build the handler, then answer (cmd, arg) until "stop"."""
    try:
        handler = make_handler(*args)
        conn.send(("ok", "ready"))
    except BaseException:  # report start-up failures to the coordinator
        conn.send(("error", traceback.format_exc()))
        return
    while True:
        cmd, arg = conn.recv()
        if cmd == "stop":
            conn.send(("ok", "stopped"))
            return
        try:
            conn.send(("ok", handler(cmd, arg)))
        except BaseException:
            conn.send(("error", traceback.format_exc()))


class PoolError(RuntimeError):
    pass


class Pool:
    """P processes running ``child_loop(conn, make_handler, *args_per_proc[p])``."""

    def __init__(
        self, make_handler: Callable[..., Handler], args_per_proc: Sequence[tuple]
    ) -> None:
        ctx = mp.get_context(START_METHOD)
        self.conns: list[Connection] = []
        self.procs: list[Any] = []
        for args in args_per_proc:
            parent, child = ctx.Pipe()
            p = ctx.Process(target=child_loop, args=(child, make_handler, *args), daemon=True)
            p.start()
            self.conns.append(parent)
            self.procs.append(p)
        self._gather()  # wait until every process is ready

    def _gather(self) -> list[Any]:
        out = []
        for i, c in enumerate(self.conns):
            status, val = c.recv()
            if status != "ok":
                raise PoolError(f"load process {i} failed:\n{val}")
            out.append(val)
        return out

    def command(
        self, cmd: str, arg: Any = None, per_proc: Sequence[Any] | None = None
    ) -> list[Any]:
        """Send to every process (``per_proc[i]`` overrides ``arg``) and wait for all replies."""
        for i, c in enumerate(self.conns):
            c.send((cmd, arg if per_proc is None else per_proc[i]))
        return self._gather()

    def close(self) -> None:
        for c in self.conns:
            try:
                c.send(("stop", None))
            except (OSError, BrokenPipeError):
                pass
        for p in self.procs:
            p.join(timeout=10)
            if p.is_alive():
                p.kill()

    def __enter__(self) -> Pool:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


# --- RSU worker CSVs ------------------------------------------------------------------------------

INT_COLS = (
    "worker", "pid", "rx_bytes", "tx_bytes", "t_decode", "t_replay", "t_step2", "t_lookup",
    "t_step3", "t_step4", "t_encode", "t_rx_abs", "t_tx_abs", "cpu_rx_ns", "cpu_tx_ns",
    "conn", "conn_seq",
)  # fmt: skip


def rsu_csv_files(folder: Path, rsu: str) -> list[Path]:
    """rsu_<X>.csv (single process) and/or rsu_<X>_w<i>.csv (workers)."""
    single = folder / f"rsu_{rsu}.csv"
    files = sorted(folder.glob(f"rsu_{rsu}_w*.csv"))
    return ([single] if single.exists() else []) + files


def read_rsu_rows(files: Sequence[Path]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for p in files:
        with p.open(newline="") as f:
            for r in csv.DictReader(f):
                d: dict[str, Any] = dict(r)
                for k in INT_COLS:
                    if k in d and d[k] != "":
                        d[k] = int(d[k])
                rows.append(d)
    return rows


def cpu_window(rows: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """CPU utilisation per worker and in total over the rows' [first rx, last tx] window.

    Rows whose reply was never written (t_tx_abs == 0) are ignored. ``cpu_cores`` = Σ Δcpu / window
    (1.0 = one core fully busy); ``util_w<i>`` = that worker's Δcpu / its own window.
    """
    done = [r for r in rows if r["t_tx_abs"] > 0]
    if not done:
        return {"rsu_rows": 0}
    t_first = min(r["t_rx_abs"] for r in done)
    t_last = max(r["t_tx_abs"] for r in done)
    out: dict[str, Any] = {
        "rsu_rows": len(done),
        "rsu_window_ns": t_last - t_first,
    }
    total_cpu = 0
    for w in sorted({r["worker"] for r in done}):
        wr = [r for r in done if r["worker"] == w]
        cpu = max(r["cpu_tx_ns"] for r in wr) - min(r["cpu_rx_ns"] for r in wr)
        wall = max(r["t_tx_abs"] for r in wr) - min(r["t_rx_abs"] for r in wr)
        total_cpu += cpu
        out[f"rows_w{w}"] = len(wr)
        out[f"util_w{w}"] = round(cpu / wall, 4) if wall > 0 else None
    out["cpu_cores"] = round(total_cpu / (t_last - t_first), 4) if t_last > t_first else None
    return out
