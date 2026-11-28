"""Tests for analysis/: statistics, formatting, run exclusion rules, provenance headers."""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

import numpy as np
import pytest

REPO = Path(__file__).resolve().parents[1]
ANALYSIS = REPO / "analysis"
if str(ANALYSIS) not in sys.path:
    sys.path.insert(0, str(ANALYSIS))

import load  # noqa: E402
import tables  # noqa: E402
from stats import bootstrap_ci_mean, run_cv, sig4, summarize  # noqa: E402

# --- stats ----------------------------------------------------------------------------------------


def test_summarize_known_values() -> None:
    x = np.arange(1, 101, dtype=float)
    s = summarize(x)
    assert s["n"] == 100
    assert s["mean"] == pytest.approx(50.5)
    assert s["sd"] == pytest.approx(np.std(x, ddof=1))
    assert s["median"] == pytest.approx(50.5)
    assert s["p5"] == pytest.approx(5.95)
    assert s["p95"] == pytest.approx(95.05)
    assert (s["min"], s["max"]) == (1.0, 100.0)
    assert s["ci_lo"] < s["mean"] < s["ci_hi"]
    assert s["boot_resamples"] == 10_000
    assert math.isnan(s["cv_runs"])


def test_bootstrap_is_deterministic_with_seed() -> None:
    x = np.random.default_rng(1).normal(10, 2, 500)
    assert bootstrap_ci_mean(x, seed=7) == bootstrap_ci_mean(x, seed=7)
    assert bootstrap_ci_mean(x, seed=7) != bootstrap_ci_mean(x, seed=8)


def test_run_cv() -> None:
    vals = np.array([9.0, 11.0, 19.0, 21.0])
    runs = np.array([1, 1, 2, 2])
    assert run_cv(vals, runs) == pytest.approx(np.std([10, 20], ddof=1) / 15)
    assert math.isnan(run_cv(vals, np.ones(4)))
    assert summarize(vals, runs)["cv_runs"] == pytest.approx(run_cv(vals, runs))


def test_summarize_empty() -> None:
    s = summarize([])
    assert s["n"] == 0 and math.isnan(s["median"])


@pytest.mark.parametrize(
    "x, want",
    [
        (1234.56, "1235"),
        (12345.6, "12350"),
        (2.5, "2.500"),
        (0.012345, "0.01235"),
        (9999.6, "10000"),
        (0.0001234, "1.234e-04"),
        (123456789.0, "1.235e+08"),
        (0.0, "0"),
        (float("nan"), "—"),
    ],
)
def test_sig4(x: float, want: str) -> None:
    assert sig4(x) == want


# --- load: exclusion rules ------------------------------------------------------------------------


def make_run(
    root: Path,
    stamp: str,
    *,
    profile: str | None = "full",
    dirty: bool = False,
    power: str = "AC Power",
    valid: bool = True,
    commit: str = "a" * 40,
    exit_code: int | None = 0,
    with_csv: bool = True,
) -> Path:
    d = root / "host1" / "failover" / stamp
    d.mkdir(parents=True)
    meta = {
        "host": {"git": {"commit": commit, "dirty": dirty}, "power_source": power,
                 "system": "Darwin", "machine": "arm64", "board_model": "Mac14,2"},
        "params": {},
        "valid": valid,
        "invalid_runs": [] if valid else [1],
    }  # fmt: skip
    (d / "meta.json").write_text(json.dumps(meta))
    if with_csv:
        (d / "failover.csv").write_text("trial,success\n0,1\n")
    if profile is not None:
        prof: dict = {"profile": profile}
        if exit_code is not None:
            prof["exit_code"] = exit_code
        (d / "profile.json").write_text(json.dumps(prof))
    return d


def test_full_profile_strict(tmp_path: Path) -> None:
    run, why = load.check_run(make_run(tmp_path, "A", dirty=True), "a" * 40)
    assert run is None and "dirty" in why
    run, why = load.check_run(make_run(tmp_path, "B", power="Battery Power"), "a" * 40)
    assert run is None and "battery" in why
    run, why = load.check_run(make_run(tmp_path, "C"), "a" * 40)
    assert run is not None and why == "" and run.warnings == []


def test_quick_profile_relaxed_but_flagged(tmp_path: Path) -> None:
    d = make_run(tmp_path, "A", profile="quick", dirty=True, power="Battery Power")
    run, _ = load.check_run(d, "a" * 40)
    assert run is not None
    text = " ".join(run.warnings)
    assert "dirty" in text and "battery" in text and "DRY RUN" in text
    assert load.is_dry_run([run])


def test_adhoc_run_is_dry_run(tmp_path: Path) -> None:
    run, _ = load.check_run(make_run(tmp_path, "A", profile=None), "a" * 40)
    assert run is not None and run.profile == "adhoc" and load.is_dry_run([run])


def test_invalid_always_excluded(tmp_path: Path) -> None:
    run, why = load.check_run(make_run(tmp_path, "A", profile="quick", valid=False), None)
    assert run is None and "invalid" in why


def test_incomplete_runs_excluded(tmp_path: Path) -> None:
    run, why = load.check_run(make_run(tmp_path, "A", with_csv=False), None)
    assert run is None and "failover.csv" in why
    run, why = load.check_run(make_run(tmp_path, "B", exit_code=None), None)
    assert run is None and "exit code" in why
    run, why = load.check_run(make_run(tmp_path, "C", exit_code=1), None)
    assert run is None and "exit code 1" in why


def _set_meta(d: Path, **kw: object) -> None:
    meta = json.loads((d / "meta.json").read_text())
    meta.update(kw)
    (d / "meta.json").write_text(json.dumps(meta))


def test_join_mismatch_is_fatal(tmp_path: Path) -> None:
    d = make_run(tmp_path, "A")
    _set_meta(d, join={"trials": 10, "trials_ok_unmatched": 2})
    with pytest.raises(load.JoinMismatchError, match="trials_ok_unmatched = 2"):
        load.check_run(d, None)
    with pytest.raises(load.JoinMismatchError):
        load.discover(tmp_path, verbose=False)


def test_clean_join_kept(tmp_path: Path) -> None:
    d = make_run(tmp_path, "A")
    _set_meta(d, join={"trials_ok_unmatched": 0, "probe_unjoined": {"rate0": 0}},
              session={"role": "vehicle host"})  # fmt: skip
    run, why = load.check_run(d, None)
    assert run is not None and why == ""


def test_unjoined_split_run_is_fatal(tmp_path: Path) -> None:
    d = make_run(tmp_path, "A")
    _set_meta(d, session={"role": "vehicle host"})
    with pytest.raises(load.JoinMismatchError, match="never joined"):
        load.check_run(d, None)


def test_join_problems_per_counter() -> None:
    assert load.join_problems("primitives", {"join": {"trials_ok_unmatched": 5}}) == []
    assert load.join_problems("storm", {"join": {"vehicle_rows_unmatched": 1}})
    assert load.join_problems("throughput", {"join": {"points_without_rsu_rows": [3]}})
    assert load.join_problems("load_latency", {"join": {"probe_unjoined": {"rate20": 1}}})
    assert load.join_problems(
        "handshake", {"join": {"runs": {"1": {"unmatched": 1}}, "rsu_duplicate_hs_id": 0}}
    )


def test_older_commit_flagged_not_excluded(tmp_path: Path) -> None:
    run, _ = load.check_run(make_run(tmp_path, "A", commit="b" * 40), "a" * 40)
    assert run is not None
    assert any("older than HEAD" in w for w in run.warnings)


def test_discover_and_select_newest(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    make_run(tmp_path, "20260101T000000Z")
    make_run(tmp_path, "20260102T000000Z")
    make_run(tmp_path, "20260103T000000Z", dirty=True)  # newest, but excluded (full + dirty)
    runs = load.discover(tmp_path)
    assert "EXCLUDED" in capsys.readouterr().out
    (sel,) = load.select(runs, "failover")
    assert sel.stamp == "20260102T000000Z"
    pinned = load.select(runs, "failover", pinned=[str(runs[0].path)])
    assert [r.stamp for r in pinned] == ["20260101T000000Z"]


# --- provenance headers ---------------------------------------------------------------------------


def test_tex_header_has_commit_inputs_and_dry_run(tmp_path: Path) -> None:
    run, _ = load.check_run(make_run(tmp_path, "A", profile="quick"), None)
    assert run is not None
    t = tables.Table("TX", "cap", ["a", "b"], [["1", "2"]], "rr", [run])
    tex = tables.render_tex(t)
    head = [ln for ln in tex.splitlines() if ln.startswith("%")]
    assert head[0].startswith("% DRY RUN")
    assert any("git HEAD:" in ln for ln in head)
    assert any(str(run.path) in ln or run.rel in ln for ln in head)
    assert r"\textbf{DRY RUN" in tex
    assert "local credential store replaces" in tex
    assert r"\toprule" in tex and r"\bottomrule" in tex


def test_full_run_has_no_dry_run_banner(tmp_path: Path) -> None:
    run, _ = load.check_run(make_run(tmp_path, "A"), None)
    assert run is not None
    tex = tables.render_tex(tables.Table("TX", "cap", ["a"], [["1"]], "r", [run]))
    assert "DRY RUN" not in tex
