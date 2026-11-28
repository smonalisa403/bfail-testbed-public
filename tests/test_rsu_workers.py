"""Multi-worker RSU server (D11) over 127.0.0.1.

``net.rsu_server --workers 2`` runs as a subprocess with a shared listening socket; 20 concurrent
handshakes must all succeed with matching session keys (RSU side through the TEST-ONLY
``BFAIL_TEST_SK_FILE``), and each worker must write its CSV and process summary on SIGTERM.
"""

from __future__ import annotations

import asyncio
import csv
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import yaml

from bfail.config import EXAMPLE_CONFIG, load_config
from net.ra_setup import setup
from net.vehicle_client import VehicleClient

REPO = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
W = 2
N = 20


def free_port() -> int:
    with socket.socket() as s:
        s.bind((HOST, 0))
        return int(s.getsockname()[1])


def _cfg(tmp: Path, port: int) -> Path:
    data = yaml.safe_load(EXAMPLE_CONFIG.read_text())
    data["rsu_a"]["host"] = HOST
    data["rsu_a"]["port"] = port
    p = tmp / "testbed.yaml"
    data["clock"] = {"require_sync": False, "ntp_server": ""}  # D16: no network in tests
    p.write_text(yaml.safe_dump(data))
    return p


def _env(sk_file: Path | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO / "src")
    env.pop("BFAIL_TEST_SK_FILE", None)
    if sk_file is not None:
        env["BFAIL_TEST_SK_FILE"] = str(sk_file)  # TEST-ONLY
    return env


def test_two_workers_share_port_and_write_csvs(tmp_path: Path) -> None:
    state = tmp_path / "state"
    setup(state, k=3)
    cfg_path = _cfg(tmp_path, free_port())
    cfg = load_config(cfg_path)
    sk_file = tmp_path / "sk.txt"
    csv_path = tmp_path / "out" / "rsu_A.csv"
    proc = subprocess.Popen(
        [sys.executable, "-m", "net.rsu_server", "--rsu", "A", "--config", str(cfg_path),
         "--state", str(state), "--workers", str(W), "--csv", str(csv_path)],
        env=_env(sk_file), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )  # fmt: skip
    try:
        summaries = [csv_path.with_name(f"rsu_A_w{i}.json") for i in range(W)]
        deadline = time.monotonic() + 20
        while not all(p.exists() for p in summaries):  # written once each worker listens
            assert proc.poll() is None, "RSU supervisor exited"
            assert time.monotonic() < deadline, "workers not ready"
            time.sleep(0.05)

        async def run() -> list[tuple[bytes, bytes]]:
            clients = [VehicleClient(cfg, i % 3, state) for i in range(N)]
            for c in clients:
                c.login()
            res = await asyncio.gather(*(c.handshake("A") for c in clients))
            return [(c.id_v, sk) for c, (sk, _rec) in zip(clients, res)]

        got = asyncio.run(run())
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=30)
    assert proc.returncode == 0

    rsu_sks = {tuple(line.split()) for line in sk_file.read_text().splitlines()}
    assert {(i.hex(), sk.hex()) for i, sk in got} == rsu_sks
    assert len(rsu_sks) == N

    rows = []
    pids = set()
    for i in range(W):
        with csv_path.with_name(f"rsu_A_w{i}.csv").open(newline="") as f:
            wr = list(csv.DictReader(f))
        rows += wr
        s = json.loads(csv_path.with_name(f"rsu_A_w{i}.json").read_text())
        pids.add(s["pid"])
        assert s["worker"] == i and s["workers"] == W and s["listen"] == "shared"
        for k in ("perf_counter_ns", "process_time_ns", "os_times_user_s", "os_times_system_s"):
            assert k in s["start"] and k in s["end"], k
        assert s["end"]["perf_counter_ns"] > s["start"]["perf_counter_ns"]
        assert s["handshakes_ok"] == len(wr)
        for r in wr:
            assert int(r["worker"]) == i
            assert int(r["t_tx_abs"]) >= int(r["t_rx_abs"]) > 0
            assert int(r["cpu_tx_ns"]) >= int(r["cpu_rx_ns"]) > 0
    assert len(pids) == W  # separate processes
    assert len(rows) == N and all(r["outcome"] == "ok" for r in rows)


def test_allow_kill_needs_single_worker(tmp_path: Path) -> None:
    r = subprocess.run(
        [sys.executable, "-m", "net.rsu_server", "--rsu", "A", "--workers", "2", "--allow-kill"],
        env=_env(), capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    assert r.returncode == 2
    assert "--allow-kill needs --workers 1" in r.stderr
