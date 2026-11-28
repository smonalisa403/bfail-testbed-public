"""Small unit tests for the E4 helpers (no timing assertions)."""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BENCH = REPO / "bench"
if str(BENCH) not in sys.path:
    sys.path.insert(0, str(BENCH))

import _loadgen  # noqa: E402
import store_scale  # noqa: E402
import storm  # noqa: E402
import throughput  # noqa: E402
import yaml  # noqa: E402

from bfail.config import EXAMPLE_CONFIG, load_config  # noqa: E402
from bfail.encoding import ser  # noqa: E402
from bfail.store import DictStore, SqliteStore, pu_from_store  # noqa: E402


def test_synthetic_fillers_valid_points_unique_ids_no_sigma() -> None:
    taken = {b"\x00" * 20}
    recs = store_scale.make_fillers(50, taken)
    assert len(recs) == 50 and len({r.id_v for r in recs}) == 50
    assert b"\x00" * 20 not in {r.id_v for r in recs}
    for r in recs:
        assert r.sigma_v == b""  # SYNTHETIC: no RA signature
        p = pu_from_store(ser(r.pu_v))  # range + on-curve check
        assert (int(p.x), int(p.y)) == (int(r.pu_v.x), int(r.pu_v.y))


def test_fillers_load_into_both_backends(tmp_path: Path) -> None:
    recs = store_scale.make_fillers(5, set())
    d = DictStore()
    d.preload(recs)
    s = SqliteStore(tmp_path / "s.sqlite")
    s.preload(recs)
    for r in recs:
        assert d.get(r.id_v) is r
        got = s.get(r.id_v)
        assert got is not None and got.sigma_v == b""
    s.close()


def test_throughput_window_and_split() -> None:
    rows = [{"t_done_abs": t, "outcome": "ok", "t_lat": 1} for t in (5, 10, 15, 20, 25)]
    assert [r["t_done_abs"] for r in throughput.window_rows(rows, 10, 20)] == [10, 15, 20]
    assert throughput.split(10, 4) == [3, 3, 2, 2]
    assert sum(throughput.split(7, 8)) == 7
    s = throughput.summarise(1, 1, rows, 10, 20, 2.0, None, {"procs": 1, "cpu_ns": 1, "wall_ns": 2})
    assert s["ok_in_window"] == 3 and s["auth_per_s"] == 1.5 and "saturated" not in s


def test_throughput_workers_auto(tmp_path: Path) -> None:
    cfg = load_config(EXAMPLE_CONFIG)
    assert cfg.throughput_workers(8) == [1, 2, 4, 8]
    assert cfg.throughput_workers(6) == [1, 2, 4, 6]
    assert cfg.throughput_workers(1) == [1]
    data = yaml.safe_load(EXAMPLE_CONFIG.read_text())
    data["throughput"]["workers"] = [1, 3]
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump(data))
    assert load_config(p).throughput_workers(8) == [1, 3]


def test_storm_layout_round_robin() -> None:
    assert storm.layout(5, 2) == [[0, 2, 4], [1, 3]]
    assert storm.layout(3, 3) == [[0], [1], [2]]


def test_cpu_window() -> None:
    rows = [
        {"worker": 0, "t_rx_abs": 100, "t_tx_abs": 200, "cpu_rx_ns": 1000, "cpu_tx_ns": 1050},
        {"worker": 0, "t_rx_abs": 300, "t_tx_abs": 400, "cpu_rx_ns": 1060, "cpu_tx_ns": 1150},
        {"worker": 1, "t_rx_abs": 100, "t_tx_abs": 400, "cpu_rx_ns": 0, "cpu_tx_ns": 300},
        {"worker": 1, "t_rx_abs": 500, "t_tx_abs": 0, "cpu_rx_ns": 0, "cpu_tx_ns": 0},  # unsent
    ]
    cw = _loadgen.cpu_window(rows)
    assert cw["rsu_rows"] == 3 and cw["rsu_window_ns"] == 300
    assert cw["util_w0"] == 0.5 and cw["util_w1"] == 1.0
    assert cw["cpu_cores"] == 1.5  # (150 + 300) / 300
