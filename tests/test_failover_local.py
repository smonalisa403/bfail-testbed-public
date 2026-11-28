"""End-to-end failover over 127.0.0.1 (docs/METHODOLOGY.md, E3, DECISIONS.md D6).

RSU-A (--allow-kill, respawned) and RSU-B run as subprocesses via ``bench/failover.py rsus``.
The vehicle runs in-process. RSU-B's SK reaches the test only through the TEST-ONLY env var
``BFAIL_TEST_SK_FILE`` (temporary file, RSU-B only).
"""

from __future__ import annotations

import asyncio
import os
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml

from bfail import params
from bfail.config import EXAMPLE_CONFIG, Config, load_config
from net.failover import TrialParams, TrialResult, run_trial
from net.ra_setup import setup
from net.vehicle_client import VehicleClient

REPO = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
HB_MS = 20
MISS = 2
RESTART_MS = 300  # RSU-A restart delay (much larger than any loopback t_total)


def free_port() -> int:
    with socket.socket() as s:
        s.bind((HOST, 0))
        return int(s.getsockname()[1])


def wait_port(port: int, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            with socket.create_connection((HOST, port), timeout=0.5):
                return
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.01)


@pytest.fixture(scope="module")
def env(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[Config, Path, Path]]:
    d = tmp_path_factory.mktemp("failover")
    state = d / "state"
    setup(state, k=2)
    data = yaml.safe_load(EXAMPLE_CONFIG.read_text())
    data["rsu_a"]["host"] = data["rsu_b"]["host"] = HOST
    data["rsu_a"]["port"], data["rsu_b"]["port"] = free_port(), free_port()
    data["failover"].update(
        hb_interval_ms=[HB_MS],
        hb_miss_count=[MISS],
        kill_delay_ms=[50, 150],
        detect_timeout_ms=3000,
        restart_delay_ms=RESTART_MS,
    )
    cfg_path = d / "testbed.yaml"
    data["clock"] = {"require_sync": False, "ntp_server": ""}  # D16: no network in tests
    cfg_path.write_text(yaml.safe_dump(data))
    cfg = load_config(cfg_path)
    sk_file = d / "sk_b.txt"

    child_env = dict(os.environ)
    child_env["PYTHONPATH"] = str(REPO / "src")
    child_env["BFAIL_TEST_SK_FILE"] = str(sk_file)  # TEST-ONLY
    proc = subprocess.Popen(
        [
            sys.executable,
            str(REPO / "bench" / "failover.py"),
            "rsus",
            "--config",
            str(cfg_path),
            "--state",
            str(state),
            "--log",
            str(d / "rsus.log"),
        ],
        env=child_env,
    )
    try:
        wait_port(cfg.rsu("A").port)
        wait_port(cfg.rsu("B").port)
        yield cfg, state, sk_file
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def _run(cfg: Config, state: Path, detect_on_close: bool, n: int) -> list[TrialResult]:
    async def go() -> list[TrialResult]:
        client = VehicleClient(cfg, 0, state)
        client.login()
        out = []
        for i in range(n):
            wait_port(cfg.rsu("A").port)  # RSU-A respawned after the previous kill
            p = TrialParams(
                hb_interval_ms=HB_MS,
                hb_miss_count=MISS,
                detect_on_close=detect_on_close,
                login_on_failover=False,
                kill_delay_ms=50 + 25 * i,
                detect_timeout_ms=cfg.detect_timeout_ms,
            )
            res = await run_trial(client, i, p)
            # restart delay: RSU-A must still be down right after the failover completed
            with pytest.raises(OSError):
                socket.create_connection((HOST, cfg.rsu("A").port), timeout=0.5).close()
            out.append(res)
        return out

    return asyncio.run(go())


def _check(res: TrialResult, sk_lines: set[str], id_hex: str) -> None:
    r = res.row
    assert r["success"] == 1, r["error"]
    assert r["error"] == ""
    assert res.sk_b is not None and len(res.sk_b) == params.HASH_LEN
    assert f"{id_hex} {res.sk_b.hex()}" in sk_lines  # SK' (vehicle) == SK (RSU-B)
    for k in (
        "t_detect",
        "t_detect_hb",
        "t_discover",
        "t_connect_b",
        "t_handshake_b",
        "t_total",
        "t_handshake_a",
    ):
        assert r[k] > 0, k
    assert r["t_login_b"] == 0
    assert r["t_total"] > r["t_detect"]
    assert r["t_total"] >= r["t_detect"] + r["t_discover"] + r["t_connect_b"] + r["t_handshake_b"]
    assert r["hb_replies"] >= 1 and r["hb_sent"] >= r["hb_replies"]
    assert "sk" not in {k.lower() for k in r}  # SK never in the row


def test_three_failovers_detect_on_close(env: tuple[Config, Path, Path]) -> None:
    cfg, state, sk_file = env
    results = _run(cfg, state, detect_on_close=True, n=3)
    lines = set(sk_file.read_text().split("\n"))
    id_hex = VehicleClient(cfg, 0, state).id_v.hex()
    assert len(results) == 3
    for res in results:
        _check(res, lines, id_hex)
        assert res.row["detect_cause"] == "closed"
    assert len({res.sk_b for res in results}) == 3


def test_silent_failure_detected_by_missed_heartbeats(env: tuple[Config, Path, Path]) -> None:
    cfg, state, sk_file = env
    (res,) = _run(cfg, state, detect_on_close=False, n=1)
    lines = set(sk_file.read_text().split("\n"))
    _check(res, lines, VehicleClient(cfg, 0, state).id_v.hex())
    assert res.row["detect_cause"] == "missed"
    # MISS consecutive missed replies need at least (MISS - 1) full intervals after the kill
    assert res.row["t_detect"] >= (MISS - 1) * HB_MS * 1_000_000
