"""Bench harness, sysinfo and the E2 join (no timing assertions — only shape/behaviour)."""

from __future__ import annotations

import csv
import gc
import socket
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BENCH = REPO / "bench"
if str(BENCH) not in sys.path:
    sys.path.insert(0, str(BENCH))

import _harness  # noqa: E402
import handshake  # noqa: E402
import sysinfo  # noqa: E402

from bfail.config import EXAMPLE_CONFIG, load_config  # noqa: E402
from net.records import hs_id  # noqa: E402


def test_time_block_shape_and_gc_restored() -> None:
    made: list[int] = []

    def mk() -> int:
        made.append(1)
        return len(made)

    ts = _harness.time_block(_harness.Bench("x", lambda v: v * 2, mk), n=50, warmup=7)
    assert len(ts) == 50
    # >= 0, not > 0: perf_counter_ns resolution is ~41.7 ns on the Apple M2 (24 MHz tick), so a
    # trivial call can legitimately read 0 ns.
    assert all(isinstance(t, int) and t >= 0 for t in ts)
    assert len(made) == 57  # one fresh input per warm-up and measured iteration
    assert gc.isenabled()


def test_out_dir_shape(tmp_path: Path) -> None:
    assert _harness.out_dir("x", tmp_path / "o") == tmp_path / "o"
    p = _harness.out_dir("unit_test_probe")
    try:
        assert p.parent.name == "unit_test_probe"
        assert p.parent.parent.name == socket.gethostname()
        assert p.parents[2] == REPO / "results" / "raw"
    finally:
        p.rmdir()
        p.parent.rmdir()


def test_collect_static_keys() -> None:
    info = sysinfo.collect_static(load_config(EXAMPLE_CONFIG))
    for k in (
        "hostname", "cpu_model", "cores_logical", "ram_bytes", "os", "kernel", "freq_governor",
        "python", "libraries", "git", "config_sha256",
    ):  # fmt: skip
        assert k in info, k
    assert info["libraries"]["pycryptodome"] != "not installed"
    assert "commit" in info["git"]


def test_run_valid() -> None:
    ok = {"vcgencmd_get_throttled": "throttled=0x0"}
    bad = {"vcgencmd_get_throttled": "throttled=0x50005"}
    na = {"vcgencmd_get_throttled": "n/a"}
    assert sysinfo.run_valid(ok, ok)[0] is True
    assert sysinfo.run_valid(ok, bad)[0] is False
    assert sysinfo.run_valid(bad, ok)[0] is False
    valid, reason = sysinfo.run_valid(na, na)
    assert valid is True and "n/a" in reason
    assert sysinfo.parse_throttled("throttled=0x50005") == 0x50005


def _write(path: Path, rows: list[dict[str, object]]) -> None:
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def test_join_matches_on_hs_id_and_counts_unmatched(tmp_path: Path) -> None:
    v_cols = {c: 1 for c in handshake.VEHICLE_COLS}
    r_cols = {c: 2 for c in handshake.RSU_COLS} | {"rx_bytes": 189, "tx_bytes": 136}
    a, b, c, w = (hs_id(bytes([i]) * 32) for i in (1, 2, 3, 9))
    _write(tmp_path / "vehicle_warmup.csv", [{"i": 0, "ok": 1, "hs_id": w, **v_cols}])
    _write(
        tmp_path / "vehicle_run1.csv",
        [
            {"run": 1, "i": 0, "ok": 1, "hs_id": a, **v_cols},
            {"run": 1, "i": 1, "ok": 1, "hs_id": b, **v_cols},  # no RSU row
        ],
    )
    rsu = [
        {"seq": i, "hs_id": h, "outcome": "ok", **r_cols} for i, h in enumerate((w, a, c))
    ]
    _write(tmp_path / "rsu.csv", rsu)
    stats = handshake.join(tmp_path, tmp_path / "rsu.csv")
    assert stats["runs"]["1"] == {"joined": 1, "vehicle_failed": 0, "unmatched": 1}
    assert stats["rsu_rows_warmup"] == 1
    assert stats["rsu_rows_unmatched_non_warmup"] == 1  # c
    with (tmp_path / "handshake_run1.csv").open() as f:
        rows = list(csv.DictReader(f))
    assert [r["hs_id"] for r in rows] == [a]
    assert rows[0]["rsu_t_step2"] == "2" and rows[0]["t_total"] == "1"
