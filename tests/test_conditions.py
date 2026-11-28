"""D14: warm / cold conditions — config, E2 gap rows, E3 RSU-B join, analysis grouping."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[1]
for sub in ("bench", "analysis"):
    p = str(REPO / sub)
    if p not in sys.path:
        sys.path.insert(0, p)

import failover  # noqa: E402  (bench/failover.py)
import handshake  # noqa: E402
import load  # noqa: E402
import tables  # noqa: E402

from bfail.config import Config  # noqa: E402
from net.records import hs_id  # noqa: E402


def _write(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def _cfg(data: dict[str, Any]) -> Config:
    return Config(data=data, path=Path("x.yaml"), sha256="0")


# --- config ---------------------------------------------------------------------------------------


def test_config_defaults_and_validation() -> None:
    c = _cfg({})
    assert c.handshake_gaps_ms == [0, 500]
    assert c.handshake_cold_total == 1000
    assert c.rsu_b_warm_rate == 200.0
    assert c.rsu_b_background_rates == [0.0, 200.0]
    assert c.rsu_b_background_warmup_ms == 1000
    assert (c.failover_trials(False), c.failover_trials(True)) == (200, 100)
    assert c.load_latency_rates == [0, 20, 50, 100, 200, 400, 800]
    c = _cfg(
        {
            "handshake": {"gap_ms": 250},
            "failover": {"rsu_b_warm_rate": 50, "trials_silent": 7, "trials_close": 3},
        }
    )
    assert c.handshake_gaps_ms == [250] and c.rsu_b_background_rates == [0.0, 50.0]
    assert (c.failover_trials(False), c.failover_trials(True)) == (7, 3)
    with pytest.raises(ValueError):
        _ = _cfg({"handshake": {"gap_ms": [-1]}}).handshake_gaps_ms
    with pytest.raises(ValueError):
        _ = _cfg({"failover": {"rsu_b_warm_rate": 0}}).rsu_b_warm_rate
    with pytest.raises(ValueError, match="rsu_b_warm_rate"):  # superseded key is rejected
        _ = _cfg({"failover": {"rsu_b_background_rate": [0, 20]}}).rsu_b_background_rates
    with pytest.raises(ValueError, match="trials_silent"):  # superseded key is rejected
        _cfg({"failover": {"trials": 200}}).failover_trials(False)


def test_labels() -> None:
    assert handshake.condition(0) == "warm" and handshake.condition(500) == "cold"
    assert load.gap_label(0) == "warm" and load.gap_label(500).startswith("cold")
    # E3 is labelled by the actual RSU-B load, never warm/cold (D14)
    assert load.rate_label(0) == "RSU-B load 0/s" and load.rate_label(200) == "RSU-B load 200/s"


def test_achieved_label_uses_recorded_rate() -> None:
    """D14 (decided): E3 tables/figures name a loaded block by its ACHIEVED rate."""
    bg = {200.0: {"rate_target": 200.0, "achieved_rate": 35.076, "handshakes": 10, "ok": 8}}
    assert load.achieved_label(0, {}) == "RSU-B load 0/s"
    assert load.achieved_label(200, bg) == "RSU-B load 35.08/s (200/s offered)"
    with pytest.raises(ValueError, match="offered"):  # never silently fall back to offered
        load.achieved_label(400, bg)


def test_read_bgload(tmp_path: Path) -> None:
    d = {"rate_target": 200.0, "achieved_rate": 35.076, "handshakes": 10, "ok": 8}
    (tmp_path / "bgload_rate200.json").write_text(json.dumps(d))
    run = load.Run("h", "failover", tmp_path, {}, "full", "pi")
    assert load.read_bgload(run) == {200.0: d}


def test_e2_cold_handshakes_per_run() -> None:
    from argparse import Namespace

    a = Namespace(n=1000, runs=5, cold_handshakes=1000)
    assert handshake.per_run(a, 0) == 1000 and handshake.per_run(a, 500) == 200
    q = Namespace(n=50, runs=2, cold_handshakes=1000)  # quick profile: capped at -n
    assert handshake.per_run(q, 500) == 50


# --- E2: gap_ms survives the join ---------------------------------------------------------------


def test_e2_join_keeps_gap(tmp_path: Path) -> None:
    v_cols = {c: 1 for c in handshake.VEHICLE_COLS}
    r_cols = {c: 2 for c in handshake.RSU_COLS} | {"rx_bytes": 189, "tx_bytes": 136}
    a, b = (hs_id(bytes([i]) * 32) for i in (1, 2))
    _write(
        tmp_path / "vehicle_run1.csv",
        [{"run": 1, "i": 0, "gap_ms": 0, "ok": 1, "hs_id": a, **v_cols}],
    )
    _write(
        tmp_path / "vehicle_run2.csv",
        [{"run": 2, "i": 0, "gap_ms": 500, "ok": 1, "hs_id": b, **v_cols}],
    )
    _write(
        tmp_path / "rsu.csv",
        [{"seq": i, "hs_id": h, "outcome": "ok", **r_cols} for i, h in enumerate((a, b))],
    )
    handshake.join(tmp_path, tmp_path / "rsu.csv")
    for r, gap in ((1, "0"), (2, "500")):
        with (tmp_path / f"handshake_run{r}.csv").open() as f:
            (row,) = list(csv.DictReader(f))
        assert row["gap_ms"] == gap


# --- E3: RSU-B join -------------------------------------------------------------------------------


def test_e3_join_rsu_b_rows(tmp_path: Path) -> None:
    a, b, bg = (hs_id(bytes([i]) * 32) for i in (1, 2, 7))
    base = {k: 0 for k in failover.FIELDS}
    trials = [
        base | {"trial": 0, "success": 1, "hs_id_b": a, "rsu_b_background_rate": 0},
        base | {"trial": 1, "success": 1, "hs_id_b": b, "rsu_b_background_rate": 20},
        base | {"trial": 2, "success": 0, "hs_id_b": "", "rsu_b_background_rate": 20},
    ]
    _write(tmp_path / "failover.csv", trials)
    rsu_cols = {c: 5 for c in failover.RSU_JOIN_COLS if c != "outcome"}
    rsu = [{"hs_id": h, "outcome": "ok", **rsu_cols} for h in (a, bg, b)]
    _write(tmp_path / "rsu_B.csv", rsu)
    (tmp_path / "meta.json").write_text("{}")
    stats = failover.join(tmp_path, tmp_path / "rsu_B.csv")
    assert stats["trials_ok_unmatched"] == 0
    assert stats["rsu_rows_background"] == 1
    with (tmp_path / "failover_joined.csv").open() as f:
        rows = list(csv.DictReader(f))
    assert rows[0]["rsu_t_step3"] == "5" and rows[2]["rsu_t_step3"] == ""
    assert json.loads((tmp_path / "meta.json").read_text())["join"]["rsu_rows"] == 3


def test_bg_vehicles_excludes_measured(tmp_path: Path) -> None:
    (tmp_path / "keys.json").write_text(json.dumps({"vehicles": [{}, {}, {}, {}]}))
    assert failover.bg_vehicles(tmp_path, measured=0) == [1, 2, 3]
    assert failover.bg_vehicles(tmp_path, measured=2, limit=2) == [0, 1]


# --- analysis -------------------------------------------------------------------------------------


def _run(tmp_path: Path, exp: str, files: dict[str, list[dict[str, Any]]]) -> load.Run:
    d = tmp_path / "host1" / exp / "20260101T000000Z"
    d.mkdir(parents=True)
    meta = {
        "host": {
            "git": {"commit": "a" * 40, "dirty": False},
            "power_source": "AC Power",
            "system": "Darwin",
        },
        "params": {},
        "valid": True,
        "invalid_runs": [],
    }
    (d / "meta.json").write_text(json.dumps(meta))
    (d / "profile.json").write_text(json.dumps({"profile": "quick", "exit_code": 0}))
    for name, rows in files.items():
        (d / name).parent.mkdir(parents=True, exist_ok=True)
        _write(d / name, rows)
    run, why = load.check_run(d, None)
    assert run is not None, why
    return run


def test_t3_has_warm_and_cold_columns(tmp_path: Path) -> None:
    rows = []
    for run_id, gap, total in ((1, 0, 1500), (2, 500, 5000)):
        for i in range(10):
            r = {"run": run_id, "i": i, "gap_ms": gap, "hs_id": f"{run_id}{i}"}
            r |= {c: total for c in handshake.VEHICLE_COLS if c.startswith("t_")}
            r |= {f"rsu_{c}": 100 for c in handshake.RSU_COLS if c != "store"}
            rows.append(r)
    run = _run(tmp_path, "handshake", {"handshake_run1.csv": rows})
    t, blob = tables.t3_handshake(run, ledger_ns=8.79e6, cite="Table VI")
    assert set(blob) >= {"warm", "cold (500 ms idle)"}
    assert any(h.startswith("Warm: median") for h in t.header)
    assert any(h.startswith("Cold (500 ms idle): median") for h in t.header)
    total = next(r for r in t.rows if "Total" in r[0])
    # warm median 1.5 µs·1e3, estimate = 1500 - 100 + 8.79e6 ns -> 8791 µs
    assert total[1] == "1.500" and total[4] == "8791"
    assert "light-traffic region" in tables.render_tex(t)


def test_t4_groups_by_rsu_b_load(tmp_path: Path) -> None:
    rows = []
    for rate in (0, 20):
        for i in range(3):
            r = {k: 1_000_000 for k in failover.FIELDS}
            r.update(
                trial=i,
                success=1,
                error="",
                detect_cause="hb",
                detect_on_close=0,
                hb_interval_ms=50,
                hb_miss_count=2,
                login_on_failover=0,
                rsu_b_background_rate=rate,
                hs_id_b=f"{rate}{i}",
            )
            rows.append(r)
    run = _run(tmp_path, "failover", {"failover.csv": rows})
    with pytest.raises(ValueError, match="offered"):  # loaded block without its summary: refuse
        tables.t4_failover(run, ledger_ns=None, cite="", e2=None)
    bg = {"rate_target": 20.0, "achieved_rate": 12.5, "handshakes": 40, "ok": 37}
    (run.path / "bgload_rate20.json").write_text(json.dumps(bg))
    t, blob = tables.t4_failover(run, ledger_ns=None, cite="", e2=None)
    assert [r[0] for r in t.rows] == ["0/s", "12.50/s (20/s offered)"]
    assert [r[1] for r in t.rows] == ["—", "3/40"]  # failed / all background handshakes
    assert "warm" not in " ".join(r[0] for r in t.rows)
    assert t.header[:2] == ["RSU-B load, achieved (offered)", "BG failed/total"]
    assert "$t_{hs,B}$ median (ms)" in t.header
    assert blob["rsu_b_load"]["RSU-B load 20/s"]["achieved_per_s"] == 12.5


def test_legacy_runs_default_conditions(tmp_path: Path) -> None:
    hs_rows = [{"run": 1, "i": 0, "hs_id": "x", "t_total": 1}]
    run = _run(tmp_path, "handshake", {"handshake_run1.csv": hs_rows})
    hs, _ = load.read_handshake(run)
    assert list(hs["gap_ms"]) == [0]  # pre-D14 E2 runs were back to back = warm


# --- E4d ------------------------------------------------------------------------------------------


def test_e4d_processes_and_vehicle_split() -> None:
    import load_latency

    c = _cfg({})
    assert [load_latency.load_procs(c, r, None) for r in (0, 20, 200, 201, 800)] == [0, 1, 1, 2, 4]
    assert load_latency.load_procs(c, 800, 2) == 2
    groups = load_latency.split_vehicles(9, 4)
    assert sorted(v for g in groups for v in g) == list(range(1, 9))  # never the probe vehicle 0
    assert all(g for g in groups)
    with pytest.raises(SystemExit):
        load_latency.split_vehicles(3, 4)


def test_t5d_from_synthetic_run(tmp_path: Path) -> None:
    summary = []
    files: dict[str, list[dict[str, Any]]] = {}
    for rate, total in ((0, 5_000_000), (200, 2_000_000)):
        summary.append(
            {
                "offered_rate": rate,
                "load_procs": 0 if rate == 0 else 1,
                "achieved_rate": rate * 0.98,
                "bg_in_window": 0,
                "bg_failed_in_window": 0,
                "bg_errors": "[]",
                "probe_n": 5,
                "probe_ok": 5,
                "probe_failed": 0,
                "probe_unjoined": 0,
                "probe_t_total_median_ns": total,
                "rsu_cpu_cores": 0.1,
                "rsu_rows_in_window": 5,
                "dir": f"rate{rate}",
            }
        )
        files[f"rate{rate}/probe.csv"] = [
            {
                "k": i,
                "ok": 1,
                "hs_id": f"{rate}{i}",
                "t_total": total,
                "rsu_t_decode": 200_000,
                "rsu_t_step2": 2 * total // 10,
                "rsu_t_step3": 2 * total // 10,
                "rsu_t_step4": total // 20,
            }
            for i in range(5)
        ]
    files["load_latency_summary.csv"] = summary
    run = _run(tmp_path, "load_latency", files)
    t, blob = tables.t5d_load_latency(run, e2=None)
    assert [r[0] for r in t.rows] == ["0", "200"]
    assert t.rows[1][4] == "2000" and t.rows[0][4] == "5000"  # probe median, µs
    assert t.rows[0][-1] == "—"  # no E2 warm run: deviation not computed


def test_full_estimate_covers_every_experiment() -> None:
    import run_all

    rows = run_all.estimate_full(_cfg({}))
    assert [r[0] for r in rows] == [e[0] for e in run_all.EXPERIMENTS]
    assert all(sec > 0 for _, _, sec in rows)
