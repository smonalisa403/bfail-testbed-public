"""Persistent TCP connections for background / load traffic (DECISIONS.md D15).

Background and load generators (E3 background on RSU-B, E4c load, E4d background) run several
complete failover authentications per TCP connection, so they do not exhaust the ephemeral port
range / TIME_WAIT table of the load host (macOS: ~550 new connections/s to one destination).
MEASURED handshakes (E2, E3 trial, E4a storm, E4d probe) keep a fresh connection each.

- A connection serves one handshake at a time (the RSU reads frames on a connection in a loop).
- ``acquire`` returns an idle connection or opens a new one (so concurrent arrivals open more
  connections); ``release`` returns it to the idle set, or closes it after
  ``per_conn`` handshakes or after any error (it is then reopened on demand).
- Every handshake row records ``conn`` (connection id in this process), ``conn_seq`` (0-based
  handshake number on that connection) and ``t_connect`` (connect time if opened for this
  handshake, else 0).

Testbed instrumentation only; protocol messages and cryptography are unchanged.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from dataclasses import dataclass, field


@dataclass
class Conn:
    id: int
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    t_connect: int
    used: int = 0
    fresh: bool = field(default=True)  # opened for the handshake that acquires it next


class ConnPool:
    """Idle-set pool of persistent connections to one RSU endpoint."""

    def __init__(self, host: str, port: int, per_conn: int) -> None:
        if per_conn < 1:
            raise ValueError("per_conn must be >= 1")
        self.host = host
        self.port = port
        self.per_conn = per_conn
        self._idle: list[Conn] = []
        self._next_id = 0
        self.opened = 0
        self.closed = 0

    async def acquire(self) -> Conn:
        while self._idle:
            c = self._idle.pop()
            if not c.writer.is_closing():
                c.fresh = False
                return c
            await self._close(c)
        t0 = time.perf_counter_ns()
        reader, writer = await asyncio.open_connection(self.host, self.port)
        c = Conn(self._next_id, reader, writer, time.perf_counter_ns() - t0)
        self._next_id += 1
        self.opened += 1
        return c

    async def release(self, c: Conn, ok: bool) -> None:
        c.used += 1
        if ok and c.used < self.per_conn and not c.writer.is_closing():
            self._idle.append(c)
        else:
            await self._close(c)

    async def _close(self, c: Conn) -> None:
        self.closed += 1
        c.writer.close()
        with contextlib.suppress(Exception):
            await c.writer.wait_closed()

    async def close_all(self) -> None:
        idle, self._idle = self._idle, []
        for c in idle:
            await self._close(c)
