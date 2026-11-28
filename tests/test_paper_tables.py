"""analysis/paper_tables.py (traceability), analysis/reprice.py, bench/primitives_cmp.py."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
for sub in ("analysis", "bench"):
    p = str(REPO / sub)
    if p not in sys.path:
        sys.path.insert(0, p)

import load  # noqa: E402
import paper_tables  # noqa: E402
import primitives_cmp  # noqa: E402
import reprice  # noqa: E402

SYMS = {"Th", "Tecm", "Tecm_fixed", "Tecm_var", "Teca", "Tmm", "Tbp"}
REAL = REPO / "results" / "summary_r1"
HAVE_REAL = all((REAL / f).exists() for f in (paper_tables.F_T2, paper_tables.F_T3,
                                              paper_tables.F_T4))  # fmt: skip


# --- reprice: counts file rules -------------------------------------------------------------------


def test_todo_blocks_are_unpriced_not_guessed() -> None:
    assert reprice.validate_counts("TODO", "x", SYMS) is None
    assert reprice.validate_counts(None, "x", SYMS) is None
    assert reprice.validate_counts({"Th": 2, "Teca": 0}, "x", SYMS) == {"Th": 2}


@pytest.mark.parametrize("bad", [{"Tfoo": 1}, {"Th": -1}, {"Th": 1.5}, {"Th": True},
                                 {"Th": "TODO"}, [1, 2]])  # fmt: skip
def test_invalid_counts_are_rejected(bad: object) -> None:
    with pytest.raises(reprice.CountsError):
        reprice.validate_counts(bad, "x", SYMS)


def test_bfail_instrumented_entities_and_phases() -> None:
    inst = reprice.bfail_instrumented()
    veh, rsu = inst["vehicle"], inst["rsu"]
    # docs/PROTOCOL_SPEC.md: vehicle 9 Th / 5 Tecm (3 fixed, 2 variable) / 1 Teca; RSU 8 / 4 / 1;
    # login 3 Th. Failover is without OBU re-login; initial adds the login.
    assert veh["failover"] == {"Th": 9, "Tecm_fixed": 3, "Tecm_var": 2, "Teca": 1}
    assert veh["initial"] == {**veh["failover"], "Th": 12}
    assert rsu["failover"] == rsu["initial"] == {"Th": 8, "Tecm_fixed": 2, "Tecm_var": 2,
                                                 "Teca": 1}  # fmt: skip
    assert reprice.collapse_tecm(veh["failover"]) == {"Th": 9, "Tecm": 5, "Teca": 1}


def test_table_iv_diff_reports_every_difference() -> None:
    inst = {"vehicle": {"initial": {"Th": 12, "Tecm_fixed": 3, "Tecm_var": 2, "Teca": 1},
                        "failover": {"Th": 9, "Tecm_fixed": 3, "Tecm_var": 2, "Teca": 1}},
            "rsu": {"initial": {"Th": 8, "Tecm_fixed": 2, "Tecm_var": 2, "Teca": 1},
                    "failover": {"Th": 8, "Tecm_fixed": 2, "Tecm_var": 2, "Teca": 1}}}  # fmt: skip
    cfg = {"schemes": {"B-FAIL": {"paper_table_iv": {
        "vehicle": {"initial": "TODO", "failover": {"Th": 9, "Tecm": 5, "Teca": 1}},
        "rsu": {"initial": {"Th": 7, "Tecm": 4, "Teca": 1, "Tmm": 1}, "failover": "TODO"},
    }}}}  # fmt: skip
    d = dict(x.split(": ", 1) for x in reprice.table_iv_diff(cfg, inst, SYMS))
    assert d["vehicle/initial"].startswith("not compared")
    assert d["vehicle/failover"] == "identical"  # unsplit Tecm compared with fixed + variable
    assert "Th: Table IV 7, instrumented 8" in d["rsu/initial"]
    assert "Tmm: Table IV 1, instrumented 0 (not counted by bfail.instrument" in d["rsu/initial"]


def _fake_e1(tmp: Path, rows: dict[tuple[str, str], list[int]]) -> load.Run:
    d = tmp / "host" / "primitives" / "20990101T000000Z"
    d.mkdir(parents=True)
    lines = ["run,primitive,param,iter,ns"]
    for (prim, param), vals in rows.items():
        lines += [f"1,{prim},{param},{i},{v}" for i, v in enumerate(vals)]
    (d / "run1.csv").write_text("\n".join(lines) + "\n")
    meta = {"host": {"libraries": {"pycryptodome": "x"}}, "params": {}}
    return load.Run("host", "primitives", d, meta, "full", "pi")


def test_price_sums_medians_and_flags_unmeasured(tmp_path: Path) -> None:
    run = _fake_e1(tmp_path, {("Th", "32B"): [10, 20, 30], ("Tecm_var", ""): [1000, 3000]})
    spec = {"Th": {"experiment": "primitives", "primitive": "Th", "param": "32B"},
            "Tecm_var": {"experiment": "primitives", "primitive": "Tecm_var", "param": ""},
            "Tecm": {"price_as": "Tecm_var"},
            "Tbp": {"experiment": "primitives_cmp", "primitive": "Tbp", "param": "BLS12-381"},
            "Tex": "TODO"}  # fmt: skip
    book = reprice.CostBook(spec, {("primitives", "pi"): run})
    total, missing, terms = reprice.price(book, {"Th": 2, "Tecm": 3}, "pi")
    assert missing == [] and total == 2 * 20 + 3 * 2000
    assert {t["symbol"]: t["price_as"] for t in terms}["Tecm"] == "Tecm_var"
    total, missing, _ = reprice.price(book, {"Th": 1, "Tbp": 1, "Tex": 1}, "pi")
    assert total is None and len(missing) == 2  # never a partial sum
    assert reprice.price(book, None, "pi")[0] is None


# --- paper_tables: trace checks -------------------------------------------------------------------


def _summary(stats: dict) -> paper_tables.Summary:
    return paper_tables.Summary("s.json", Path("s.json"), {"stats": stats}, "0" * 64, ["x"])


def test_check_returns_value_or_raises() -> None:
    s = _summary({"k": {"median": 1.5, "n": 3.0, "nan": None}})
    assert paper_tables.check(s, ["k", "median"], 1.5) == 1.5
    with pytest.raises(paper_tables.TraceError):
        paper_tables.check(s, ["k", "median"], 1.5000001)
    with pytest.raises(paper_tables.TraceError):
        paper_tables.check(s, ["k", "missing"], 1.0)


def test_unit_rule() -> None:
    assert paper_tables.row_unit(999_999.0) == "µs"
    assert paper_tables.row_unit(1_000_000.0) == "ms"


def test_dry_run_summary_is_refused(tmp_path: Path) -> None:
    (tmp_path / "s.json").write_text(json.dumps({"dry_run": True, "provenance": [], "stats": {}}))
    with pytest.raises(paper_tables.TraceError, match="DRY RUN"):
        paper_tables.read_summary(tmp_path, "s.json")


def test_provenance_inputs_parsed(tmp_path: Path) -> None:
    run = "  results/raw/h/primitives/20261123T171849Z  (commit 309828fdc2, profile full)"
    prov = ["Generated by analysis/tables.py", "Inputs:", run]
    blob = {"dry_run": False, "provenance": prov, "stats": {}}
    (tmp_path / "s.json").write_text(json.dumps(blob))
    s = paper_tables.read_summary(tmp_path, "s.json")
    assert s.inputs == ["results/raw/h/primitives/20261123T171849Z"]


@pytest.mark.skipif(not HAVE_REAL, reason="results/summary_r1 and raw runs not present")
def test_real_tables_trace_and_tampering_is_caught(tmp_path: Path) -> None:
    out = tmp_path / "ok"
    assert paper_tables.main(["--out", str(out), "--doc", str(tmp_path / "doc.md")]) == 0
    cells = json.loads((out / "paper_numbers.json").read_text())["cells"]
    assert cells and all(c["raw"] for c in cells)
    # tamper one median in a copy of the summary: the generator must refuse
    bad = tmp_path / "bad"
    shutil.copytree(REAL, bad)
    p = bad / paper_tables.F_T2
    d = json.loads(p.read_text())
    d["stats"]["pi|Th|32B"]["median"] += 1.0
    p.write_text(json.dumps(d))
    assert paper_tables.main(["--summary", str(bad), "--doc", str(tmp_path / "d2.md")]) == 2


# --- primitives_cmp -------------------------------------------------------------------------------


def test_pi_clock_must_be_pinned() -> None:
    pi = {"board_model": "Raspberry Pi 4 Model B Rev 1.2"}
    with pytest.raises(SystemExit):
        primitives_cmp.require_pinned_clock({**pi, "cpu_freq_min_khz": "600000",
                                             "cpu_freq_max_khz": "1500000"})  # fmt: skip
    with pytest.raises(SystemExit):
        primitives_cmp.require_pinned_clock(pi)
    ok = primitives_cmp.require_pinned_clock({**pi, "cpu_freq_min_khz": "600000",
                                              "cpu_freq_max_khz": "600000"})  # fmt: skip
    assert "600 MHz" in ok
    assert "not pinned" in primitives_cmp.require_pinned_clock({"board_model": "Mac14,2"})


def test_comparison_benches_run_once() -> None:
    bls = pytest.importorskip("py_arkworks_bls12381")
    primitives_cmp.self_check(bls)
    names = []
    for b in primitives_cmp.comparison_benches(bls):
        b.fn(b.make_input())
        names.append(b.name)
    assert {"Tbp", "Tmtp", "Tsenc", "Tsdec", "Tmi"} <= set(names)
    assert "primitives_cmp" in load.REQUIRED
