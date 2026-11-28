"""One end-to-end failover trial, vehicle side (docs/METHODOLOGY.md, E3, DECISIONS.md D6).

Flow: handshake with RSU-A → persistent heartbeat connection to RSU-A → random delay →
TESTBED-ONLY CTRL_KILL to RSU-A → failure declared by the heartbeat monitor → select RSU-B from the
static beacon list → (optional OBU re-login) → connect + handshake with RSU-B → SK' established.

All durations come from ``time.perf_counter_ns`` on the vehicle's clock only (raw ns):
- t_detect      CTRL_KILL sent → RSU-A declared failed (primary, D6)
- t_detect_hb   last good heartbeat reply → RSU-A declared failed (secondary, D6)
- t_discover    reading ⟨RSU id, PU_R⟩ of RSU-B (static beacon.json)
- t_login_b     OBU re-login (only if login_on_failover; else 0)
- t_connect_b   TCP connect to RSU-B
- t_handshake_b Step-1 start → SK' with RSU-B (same definition as E2 t_total)
- t_total       CTRL_KILL sent → SK' with RSU-B (includes detect, discover, login, connect)
- t_handshake_a initial handshake with RSU-A (context only)

TESTBED ADDITIONS (not the paper's cryptography): heartbeat, kill control, static beacon (PU_R
authenticity assumed), local credential store replacing the blockchain lookup,
OBU stores PU_V/σ_V (D4).
SK is never written to a row.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any

from bfail.errors import RemoteError

from .beacon import get_rsu
from .heartbeat import HeartbeatMonitor
from .vehicle_client import VehicleClient

FIELDS = [
    "trial",
    "hb_interval_ms",
    "hb_miss_count",
    "detect_on_close",
    "login_on_failover",
    "kill_delay_ms",
    "success",
    "error",
    "detect_cause",
    "t_detect",
    "t_detect_hb",
    "t_discover",
    "t_login_b",
    "t_connect_b",
    "t_handshake_b",
    "t_total",
    "t_handshake_a",
    "hb_sent",
    "hb_replies",
    # D14: vehicle split of the RSU-B handshake (t_handshake_b = step1 + encode + rtt + decode +
    # step5) and the key to join RSU-B's own per-step rows (rsu_B.csv)
    "hs_id_b",
    "t_step1_b",
    "t_encode_b",
    "t_rtt_b",
    "t_decode_b",
    "t_step5_b",
    # D14: background load on RSU-B during the trial (auth/s; 0 = cold, > 0 = warm); set by bench
    "rsu_b_background_rate",
]


class FailoverTrialError(Exception):
    """Base class for testbed failures of a failover trial (not protocol errors)."""


class NoHeartbeatReply(FailoverTrialError):
    """No heartbeat reply was received from RSU-A before the kill was due."""


class PrematureFailure(FailoverTrialError):
    """RSU-A was declared failed before the kill was sent."""


class DetectTimeout(FailoverTrialError):
    """No failure was declared within detect_timeout_ms after the kill was sent."""


@dataclass(frozen=True)
class TrialParams:
    hb_interval_ms: int
    hb_miss_count: int
    detect_on_close: bool
    login_on_failover: bool
    kill_delay_ms: float
    detect_timeout_ms: int


@dataclass
class TrialResult:
    row: dict[str, Any]
    sk_b: bytes | None  # returned for tests only; never written


async def run_trial(client: VehicleClient, trial: int, p: TrialParams) -> TrialResult:
    """Run one failover trial (E3). Never raises for trial failures; records them in the row."""
    pc = time.perf_counter_ns
    cfg = client.cfg
    row: dict[str, Any] = {k: 0 for k in FIELDS}
    row.update(
        trial=trial,
        hb_interval_ms=p.hb_interval_ms,
        hb_miss_count=p.hb_miss_count,
        detect_on_close=int(p.detect_on_close),
        login_on_failover=int(p.login_on_failover),
        kill_delay_ms=round(p.kill_delay_ms, 3),
        error="",
        detect_cause="",
        hs_id_b="",
    )
    sk_b: bytes | None = None
    hb: HeartbeatMonitor | None = None
    try:
        if client.session is None:
            client.login()
        _, rec_a = await client.handshake("A")
        row["t_handshake_a"] = rec_a["t_total"]

        ep_a = cfg.rsu("A")
        reader, writer = await asyncio.open_connection(ep_a.host, ep_a.port)
        hb = HeartbeatMonitor(reader, writer, p.hb_interval_ms, p.hb_miss_count, p.detect_on_close)
        hb.start()

        await asyncio.sleep(p.kill_delay_ms / 1000.0)
        if hb.failed.is_set():
            raise PrematureFailure(f"declared {hb.cause} before kill")
        if hb.hb_replies == 0:
            raise NoHeartbeatReply("no heartbeat reply before kill")

        t_kill = hb.send_kill()
        try:
            await asyncio.wait_for(hb.failed.wait(), p.detect_timeout_ms / 1000.0)
        except asyncio.TimeoutError:
            raise DetectTimeout(f"no failure declared within {p.detect_timeout_ms} ms") from None
        row["detect_cause"] = hb.cause
        row["t_detect"] = hb.t_declared_ns - t_kill
        row["t_detect_hb"] = hb.t_declared_ns - hb.t_last_good_ns
        row["hb_sent"] = hb.hb_sent
        row["hb_replies"] = hb.hb_replies

        t0 = pc()
        entry_b = get_rsu(cfg, "B", client.state_dir)
        row["t_discover"] = pc() - t0

        if p.login_on_failover:
            row["t_login_b"] = client.login()

        sk_b, rec_b = await client.handshake("B", beacon=entry_b)
        row["t_total"] = client.t_sk_ns - t_kill
        row["t_connect_b"] = rec_b["t_connect"]
        row["t_handshake_b"] = rec_b["t_total"]
        row["hs_id_b"] = rec_b["hs_id"]
        for k in ("t_step1", "t_encode", "t_rtt", "t_decode", "t_step5"):
            row[f"{k}_b"] = rec_b[k]
        row["success"] = 1
    except Exception as exc:  # recorded per trial (bench must survive a failed trial)
        row["success"] = 0
        row["error"] = (
            f"RemoteError:{exc.name}" if isinstance(exc, RemoteError) else type(exc).__name__
        )
        sk_b = None
    finally:
        if hb is not None:
            if not row["detect_cause"] and hb.cause:  # e.g. PrematureFailure: missed vs closed
                row["detect_cause"] = hb.cause
            if not row["hb_sent"]:
                row["hb_sent"], row["hb_replies"] = hb.hb_sent, hb.hb_replies
            await hb.close()
    return TrialResult(row=row, sk_b=sk_b)
