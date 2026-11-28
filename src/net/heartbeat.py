"""Vehicle-side heartbeat monitor for the serving RSU (TESTBED ADDITION, docs/METHODOLOGY.md, E3).

Not part of the paper's cryptography; stated in the paper as a failover testbed addition.

- The vehicle sends a 1-byte HEARTBEAT (0x10) every ``interval_ms`` on a persistent TCP connection;
  the RSU echoes the byte.
- Ticks follow an absolute schedule (``loop.time()``), so the interval does not drift.
- At each tick, a heartbeat still unanswered from the previous tick counts as one missed reply; the
  RSU is declared failed when ``miss_count`` consecutive replies are missed (cause ``"missed"``).
  Replies carry no sequence number (1 byte), so a late reply is credited to the outstanding
  heartbeat.
- A closed connection (EOF / ConnectionError):
  * ``detect_on_close=True``  → declared failed at once (cause ``"closed"``; best case);
  * ``detect_on_close=False`` → ignored (models a silent failure such as power loss, where no
    FIN/RST reaches the vehicle); later heartbeats are not sent and keep counting as missed.
- Timestamps are ``time.perf_counter_ns`` on the vehicle's clock only (D6).
- ``send_kill`` writes the TESTBED-ONLY CTRL_KILL byte (0x7E) on the same connection (D6).
"""

from __future__ import annotations

import asyncio
import contextlib
import time

from bfail import messages

CAUSE_CLOSED = "closed"
CAUSE_MISSED = "missed"


class HeartbeatMonitor:
    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        interval_ms: float,
        miss_count: int,
        detect_on_close: bool,
    ) -> None:
        if interval_ms <= 0 or miss_count < 1:
            raise ValueError("interval_ms must be > 0 and miss_count >= 1")
        self.reader = reader
        self.writer = writer
        self.interval_s = interval_ms / 1000.0
        self.miss_count = miss_count
        self.detect_on_close = detect_on_close

        self.failed = asyncio.Event()
        self.cause = ""
        self.t_declared_ns = 0
        self.t_last_good_ns = 0  # 0 until the first reply
        self.hb_sent = 0
        self.hb_replies = 0
        self.misses = 0
        self.link_closed = False  # transport saw EOF/error (only acted on if detect_on_close)

        self._outstanding = False
        self._tasks: list[asyncio.Task[None]] = []

    # --- lifecycle -------------------------------------------------------------------------------

    def start(self) -> None:
        self._tasks = [
            asyncio.ensure_future(self._tick_loop()),
            asyncio.ensure_future(self._read_loop()),
        ]

    async def close(self) -> None:
        for t in self._tasks:
            t.cancel()
        for t in self._tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await t
        self.writer.close()
        with contextlib.suppress(Exception):
            await self.writer.wait_closed()

    # --- control ---------------------------------------------------------------------------------

    def send_kill(self) -> int:
        """Send the TESTBED-ONLY CTRL_KILL byte; return perf_counter_ns just before writing."""
        t = time.perf_counter_ns()
        self.writer.write(bytes([messages.CTRL_KILL]))
        return t

    # --- internals -------------------------------------------------------------------------------

    def _declare(self, cause: str) -> None:
        if not self.failed.is_set():
            self.t_declared_ns = time.perf_counter_ns()
            self.cause = cause
            self.failed.set()

    def _send_hb(self) -> None:
        self._outstanding = True
        self.hb_sent += 1
        if self.link_closed:
            return  # silent-failure mode: nothing can be sent; still counts as an unanswered HB
        try:
            self.writer.write(bytes([messages.HEARTBEAT]))
        except (ConnectionError, RuntimeError, OSError):
            self.link_closed = True

    async def _tick_loop(self) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time()
        while not self.failed.is_set():
            if self._outstanding:
                self.misses += 1
                if self.misses >= self.miss_count:
                    self._declare(CAUSE_MISSED)
                    return
            self._send_hb()
            deadline += self.interval_s
            await asyncio.sleep(max(0.0, deadline - loop.time()))

    async def _read_loop(self) -> None:
        try:
            while True:
                b = await self.reader.readexactly(1)
                if b[0] != messages.HEARTBEAT:
                    continue  # e.g. an ERROR frame start; not a heartbeat reply
                self.t_last_good_ns = time.perf_counter_ns()
                self.hb_replies += 1
                self.misses = 0
                self._outstanding = False
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            self.link_closed = True
            if self.detect_on_close:
                self._declare(CAUSE_CLOSED)
