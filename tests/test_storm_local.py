"""Tiny E4a storm (N = 5, one trial) over 127.0.0.1, plus the registration check."""

from __future__ import annotations

import csv
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import yaml

from bfail.config import EXAMPLE_CONFIG
from net.ra_setup import setup

REPO = Path(__file__).resolve().parents[1]
STORM = REPO / "bench" / "storm.py"
HOST = "127.0.0.1"
N = 5


def free_port() -> int:
    with socket.socket() as s:
        s.bind((HOST, 0))
        return int(s.getsockname()[1])


def _env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO / "src")
    env.pop("BFAIL_TEST_SK_FILE", None)
    return env


def _cfg(tmp: Path) -> Path:
    data = yaml.safe_load(EXAMPLE_CONFIG.read_text())
    for k in ("rsu_a", "rsu_b"):
        data[k]["host"] = HOST
        data[k]["port"] = free_port()
    data["storm"].update(
        n_vehicles=[N], trials=1, settle_ms=50, release_ms=100, rsu_a_restart_ms=300,
        load_processes=2,
    )  # fmt: skip
    p = tmp / "testbed.yaml"
    data["clock"] = {"require_sync": False, "ntp_server": ""}  # D16: no network in tests
    p.write_text(yaml.safe_dump(data))
    return p


def _read(p: Path) -> list[dict[str, str]]:
    with p.open(newline="") as f:
        return list(csv.DictReader(f))


def test_tiny_storm_all_vehicles_reach_rsu_b(tmp_path: Path) -> None:
    state = tmp_path / "state"
    setup(state, k=N)
    cfg = _cfg(tmp_path)
    out = tmp_path / "out"
    r = subprocess.run(
        [sys.executable, str(STORM), "local", "--config", str(cfg), "--state", str(state),
         "--out", str(out), "-q"],
        env=_env(), capture_output=True, text=True, timeout=180,
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr

    trials = _read(out / "storm_trials.csv")
    assert len(trials) == 1
    t = trials[0]
    assert (int(t["n"]), int(t["ok"]), int(t["failed"]), int(t["stale"])) == (N, N, 0, 0)
    assert int(t["serve_ok"]) == N and int(t["time_to_last_sk"]) > 0

    veh = _read(out / "storm_vehicles.csv")
    assert sorted(int(v["vehicle"]) for v in veh) == list(range(N))
    assert {v["proc"] for v in veh} == {"0", "1"}
    for v in veh:
        assert v["outcome"] == "ok"
        assert int(v["t_conn_lat"]) >= int(v["t_lat"]) > 0
        assert int(v["t_sk_rel"]) > 0

    joined = _read(out / "storm_joined.csv")
    assert all(j["rsu_outcome"] == "ok" and int(j["rsu_t_proc"]) > 0 for j in joined)
    rsu_trials = _read(out / "storm_rsu_trials.csv")
    assert int(rsu_trials[0]["rsu_rows"]) == N and float(rsu_trials[0]["cpu_cores"]) > 0

    meta = json.loads((out / "meta.json").read_text())
    lg = meta["params"]["load_generator"]
    assert lg["processes"] == 2 and lg["vehicles_per_process"] == [3, 2]
    assert lg["start_method"] == "spawn"
    assert meta["join"]["vehicle_rows_unmatched"] == 0
    assert any("precomputes MSG1" in n for n in meta["testbed_notes"])


def test_storm_refuses_too_few_registered_vehicles(tmp_path: Path) -> None:
    state = tmp_path / "state"
    setup(state, k=2)
    cfg = _cfg(tmp_path)
    r = subprocess.run(
        [sys.executable, str(STORM), "vehicles", "--config", str(cfg), "--state", str(state),
         "--n", "3", "--out", str(tmp_path / "o")],
        env=_env(), capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert r.returncode != 0
    assert "python -m net.ra_setup --k 3 --force" in r.stderr
