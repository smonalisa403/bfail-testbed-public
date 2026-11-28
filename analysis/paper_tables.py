"""Paper Tables A and B, plus the traceability map docs/PAPER_NUMBERS.md (no hand-typed numbers).

Inputs
- ``results/summary_r1/stats_T2_primitives.json``, ``stats_T3_handshake_pi.json`` and
  ``stats_T4_failover_pi.json`` (written by analysis/tables.py; summary_r1 supersedes summary).
- The raw run folders named in each JSON's provenance block. Every printed cell is recomputed
  from them, and the script STOPS (exit 2) if a value differs from the summary JSON, if an input
  run is excluded by analysis/load.py, or if the raw files are missing.

Outputs (default ``results/summary_r1/``)
- ``TA_primitives_steps.tex``    Table A: median and n of T_h (SHA-256, 32 B), T_ecm k·G, T_ecm k·P,
  T_eca, T_lk (dict, SQLite) and Steps 1, 2–4, 5, on the OBU (Pi) and the RSU host (laptop).
- ``TB_handshake_failover.tex``  Table B: (a) E2 handshake warm / cold (median, p95, n, failures)
  and the ledger-substituted estimate; (b) E3 failover detection / re-authentication / total,
  one row per configuration, silent failure and closed connection, with trials and failures.
- ``paper_numbers.json``         every printed cell → summary JSON key path + raw files + selection.
- ``docs/PAPER_NUMBERS.md``      the same map for people, plus definitions (warm/cold, failures).

Units are shown per row (Table A) or per column (Table B); 4 significant digits (stats.sig4).
The ledger column is an ESTIMATE from config/cited_constants.yaml (D5).

Usage:  python analysis/paper_tables.py [--summary DIR] [--out DIR] [--doc PATH] [--raw DIR]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import load
import numpy as np
import pandas as pd
from stats import sig4
from tables import _tex_escape, cited_ledger_ns

TOOL = "analysis/paper_tables.py"
SUMMARY_R1 = load.REPO / "results" / "summary_r1"
DOC = load.REPO / "docs" / "PAPER_NUMBERS.md"
F_T2, F_T3, F_T4 = (
    "stats_T2_primitives.json",
    "stats_T3_handshake_pi.json",
    "stats_T4_failover_pi.json",
)
NS = {"µs": 1e3, "ms": 1e6}
TEX_UNIT = {"µs": r"$\mu$s", "ms": "ms"}
ROLE_NAME = {"pi": "OBU (Raspberry Pi)", "laptop": "RSU host (laptop)"}
LOCAL_STORE = (
    "Testbed: a local credential store replaces the Hyperledger Fabric ledger lookup in every "
    "measured value"
)
D4 = r"testbed assumption (D4): the OBU also stores $PU_V$ and $\sigma_V$"


class TraceError(RuntimeError):
    """A paper number cannot be traced: raw and summary disagree, or an input is missing."""


# --- inputs ---------------------------------------------------------------------------------------


@dataclass
class Summary:
    name: str
    path: Path
    data: dict[str, Any]
    sha256: str
    inputs: list[str]  # raw run folders, repo-relative, as listed in the provenance block

    @property
    def stats(self) -> dict[str, Any]:
        return self.data["stats"]

    def get(self, *key: str) -> Any:
        node: Any = self.stats
        for k in key:
            if not isinstance(node, dict) or k not in node:
                raise TraceError(f"{self.name}: key {' → '.join(key)} not found")
            node = node[k]
        return node


_PROV_INPUT = re.compile(r"^\s+(results/raw/\S+)\s+\(commit")


def read_summary(folder: Path, name: str) -> Summary:
    p = folder / name
    if not p.exists():
        raise TraceError(f"{p} missing (run analysis/tables.py --out {folder})")
    blob = p.read_bytes()
    data = json.loads(blob)
    if data.get("dry_run"):
        raise TraceError(f"{p} is a DRY RUN summary — not paper numbers")
    ins = [m.group(1) for ln in data.get("provenance", []) if (m := _PROV_INPUT.match(ln))]
    if not ins:
        raise TraceError(f"{p}: provenance lists no raw input folder")
    return Summary(name, p, data, hashlib.sha256(blob).hexdigest(), ins)


def input_runs(s: Summary, raw_root: Path) -> list[load.Run]:
    """The raw runs a summary was built from, re-checked with load.check_run (same exclusions)."""
    head, _ = load.head_commit()
    out = []
    for rel in s.inputs:
        p = raw_root / Path(rel).relative_to("results/raw")
        if not p.is_dir():
            raise TraceError(f"{s.name}: input run {rel} not found under {raw_root}")
        run, reason = load.check_run(p, head)
        if run is None:
            raise TraceError(f"{s.name}: input run {rel} is EXCLUDED ({reason})")
        out.append(run)
    return out


# --- traced cells ---------------------------------------------------------------------------------


@dataclass
class Cell:
    table: str
    row: str
    column: str
    printed: str
    unit: str
    value: float  # unscaled (ns for times, count for n)
    summary: str  # summary JSON file name, or "" if the value comes from raw files only
    key: list[str]  # JSON path under "stats"
    raw: list[str]  # raw files (repo-relative globs)
    selection: str  # rows, column and statistic computed from the raw files


def same(a: Any, b: Any) -> bool:
    if a is None or b is None:
        return a is None and b is None
    fa, fb = float(a), float(b)
    if math.isnan(fa) or math.isnan(fb):
        return math.isnan(fa) and math.isnan(fb)
    return fa == fb


def check(summary: Summary, key: list[str], raw_value: float) -> float:
    """Return the summary value at ``key`` after checking it equals the raw recomputation."""
    sv = summary.get(*key)
    if not same(sv, raw_value):
        raise TraceError(
            f"{summary.name} {' → '.join(key)} = {sv!r} but the raw files give {raw_value!r}"
        )
    return float(sv)


def median(x: np.ndarray) -> float:
    """Same statistic as stats.summarize (numpy median on float64)."""
    return float(np.median(np.asarray(x, dtype=float)))


def p95(x: np.ndarray) -> float:
    """Same statistic as stats.summarize (numpy percentile, linear interpolation)."""
    return float(np.percentile(np.asarray(x, dtype=float), 95))


def fmt(ns: float, unit: str) -> str:
    return sig4(ns / NS[unit])


def row_unit(obu_median_ns: float) -> str:
    """Table A unit rule: ms if the OBU median is ≥ 1 ms, else µs."""
    return "ms" if obu_median_ns >= 1e6 else "µs"


# --- Table A --------------------------------------------------------------------------------------


@dataclass
class TableOut:
    name: str
    tex: str
    cells: list[Cell]
    used: list[load.Run]
    summaries: list[Summary]
    facts: dict[str, Any] = field(default_factory=dict)


def _clock(h: dict[str, Any]) -> str:
    lo, hi = h.get("cpu_freq_min_khz"), h.get("cpu_freq_max_khz")
    if lo not in (None, "", "n/a") and str(lo) == str(hi):
        return f"CPU pinned at {int(str(lo)) // 1000} MHz ({h.get('freq_governor')} governor)"
    return "CPU frequency not pinned (OS-managed)"


def _libs(h: dict[str, Any]) -> str:
    lib = h.get("libraries", {})
    return (
        f"Python {h.get('python', {}).get('version')}, pycryptodome {lib.get('pycryptodome')}, "
        f"gmpy2 {lib.get('gmpy2')} ({lib.get('gmpy2_backend')}), hashlib "
        f"{lib.get('hashlib_openssl')}, SQLite {lib.get('sqlite3')}"
    )


def table_a(t2: Summary, raw_root: Path) -> TableOut:
    runs = {r.role: r for r in input_runs(t2, raw_root)}
    for role in ("pi", "laptop"):
        if role not in runs:
            raise TraceError(f"{t2.name}: no {role} E1 run among the inputs {t2.inputs}")
    data = {role: load.read_primitives(r) for role, r in runs.items()}
    store = {role: r.meta["params"]["store_size"] for role, r in runs.items()}
    if store["pi"] != store["laptop"]:
        raise TraceError(f"E1 store sizes differ between hosts: {store}")
    k = store["pi"]
    spec = [
        (r"$T_h$ SHA-256 (32\,B input)", "Th", "32B"),
        (r"$T_{ecm}$ $k\cdot G$ (fixed base)", "Tecm_fixed", ""),
        (r"$T_{ecm}$ $k\cdot P$ (variable base)", "Tecm_var", ""),
        (r"$T_{eca}$ $P+Q$", "Teca", ""),
        (r"$T_{lk}$ dict", "Tlookup", f"dict n={k}"),
        (r"$T_{lk}$ SQLite", "Tlookup", f"sqlite n={k}"),
        ("Step 1 (vehicle)", "C_vehicle_step1", ""),
        ("Steps 2--4 (RSU, dict store)", "C_rsu_steps2_4", "dict store"),
        ("Step 5 (vehicle)", "C_vehicle_step5", ""),
    ]
    cells: list[Cell] = []
    body: list[str] = []
    for label, prim, param in spec:
        vals: dict[str, tuple[float, int, str]] = {}
        for role in ("pi", "laptop"):
            df = data[role]
            m = df[(df["primitive"] == prim) & (df["param"].astype(str) == param)]
            if m.empty:
                raise TraceError(f"{runs[role].rel}: no raw rows for {prim} ({param!r})")
            key = f"{role}|{prim}|{param}"
            med = check(t2, [key, "median"], median(m["ns"].to_numpy()))
            n = int(check(t2, [key, "n"], float(len(m))))
            vals[role] = (med, n, key)
        unit = row_unit(vals["pi"][0])
        cells_row = [label, TEX_UNIT[unit]]
        for role in ("pi", "laptop"):
            med, n, key = vals[role]
            raw = [f"{runs[role].rel}/run*.csv"]
            sel = f"rows primitive == '{prim}' and param == '{param}'; column ns"
            txt = _strip(label)
            cells.append(Cell("A", txt, f"{ROLE_NAME[role]} median", fmt(med, unit), unit, med,
                              t2.name, [key, "median"], raw, sel + "; median"))  # fmt: skip
            cells.append(Cell("A", txt, f"{ROLE_NAME[role]} n", str(n), "count", n,
                              t2.name, [key, "n"], raw, sel + "; row count"))  # fmt: skip
            cells_row += [fmt(med, unit), str(n)]
        body.append(" & ".join(cells_row) + r" \\")
    hp, hl = runs["pi"].meta["host"], runs["laptop"].meta["host"]
    pp = runs["pi"].meta["params"]
    notes = [
        LOCAL_STORE,
        f"OBU: {hp.get('board_model')}, {hp.get('cpu_model')}, {_clock(hp)}; {_libs(hp)}",
        f"RSU host: {hl.get('board_model')} ({hl.get('cpu_model')}), {hl.get('power_source')}; "
        f"{_libs(hl)}",
        f"n = timed iterations pooled over {pp.get('runs')} runs $\\times$ "
        f"{pp.get('iterations_per_run')} (after {pp.get('warmup')} unrecorded warm-up "
        "iterations); one call per iteration, fresh random input, timer overhead not subtracted",
        f"$T_{{lk}}$: local store holding {k} registered vehicles",
        "Steps: the pure protocol functions without network (Sec. IV-D); Step 2 includes the "
        "local lookup (dict store); Steps 2--4 on the OBU host are reported for comparison only",
        "unit per row: ms if the OBU median is $\\geq$ 1 ms, otherwise $\\mu$s; 4 significant "
        "digits",
        D4,
    ]
    tex = _render(
        load.provenance(list(runs.values()), TOOL) + _summary_prov([t2]),
        "tab:paper_A_primitives",
        "Median execution time of the primitives and protocol steps on the OBU and the RSU host "
        "(E1).",
        [
            r"\begin{tabular}{llrrrr}",
            r"\toprule",
            r" & & \multicolumn{2}{c}{OBU (Raspberry Pi)} & \multicolumn{2}{c}{RSU host (laptop)} "
            r"\\",
            r"\cmidrule(lr){3-4}\cmidrule(lr){5-6}",
            r"Operation & Unit & Median & $n$ & Median & $n$ \\",
            r"\midrule",
            *body,
            r"\bottomrule",
            r"\end{tabular}",
        ],
        notes,
        wide=False,
        dry=load.is_dry_run(list(runs.values())),
    )
    return TableOut("TA_primitives_steps", tex, cells, list(runs.values()), [t2],
                    {"store_size": k})  # fmt: skip


# --- Table B --------------------------------------------------------------------------------------


def _e2_failures(run: load.Run, hs: pd.DataFrame) -> dict[float, int]:
    """Failed E2 handshakes per gap, from the join counters in meta.json (per run → its gap)."""
    per_run = (run.meta.get("join") or {}).get("runs") or {}
    gap_of = hs.groupby("run")["gap_ms"].agg(lambda s: sorted(set(s)))
    out: dict[float, int] = {}
    for r, gaps in gap_of.items():
        if len(gaps) != 1:
            raise TraceError(f"{run.rel}: run {r} mixes gaps {gaps}")
        st = per_run.get(str(r))
        if st is None or "vehicle_failed" not in st:
            raise TraceError(f"{run.rel}: meta.json join has no vehicle_failed for run {r}")
        out[float(gaps[0])] = out.get(float(gaps[0]), 0) + int(st["vehicle_failed"])
    return out


def table_b(t3: Summary, t4: Summary, raw_root: Path) -> TableOut:
    (e2,) = input_runs(t3, raw_root)
    (e3,) = input_runs(t4, raw_root)
    ledger_ns, cite = cited_ledger_ns()
    cells: list[Cell] = []
    hs, _ = load.read_handshake(e2)
    fails = _e2_failures(e2, hs)
    raw2 = [f"{e2.rel}/handshake_run*.csv"]
    a_rows: list[str] = []
    for g in sorted(hs["gap_ms"].unique()):
        lab = load.gap_label(g)
        h = hs[hs["gap_ms"] == g]
        sel = f"rows gap_ms == {g:g}"
        tt = h["t_total"].to_numpy()
        n = int(check(t3, [lab, "t_total", "n"], float(len(tt))))
        med = check(t3, [lab, "t_total", "median"], median(tt))
        hi = check(t3, [lab, "t_total", "p95"], p95(tt))
        row_txt = f"E2 {lab}"
        cells += [
            Cell("B(a)", row_txt, "n", str(n), "count", n, t3.name, [lab, "t_total", "n"], raw2,
                 sel + "; row count"),
            Cell("B(a)", row_txt, "Failed", str(fails.get(float(g), 0)), "count",
                 fails.get(float(g), 0), "", [], [f"{e2.rel}/meta.json"],
                 "join.runs[<run>].vehicle_failed summed over the runs with this gap"),
            Cell("B(a)", row_txt, "t_total median", fmt(med, "ms"), "ms", med, t3.name,
                 [lab, "t_total", "median"], raw2, sel + "; column t_total; median"),
            Cell("B(a)", row_txt, "t_total p95", fmt(hi, "ms"), "ms", hi, t3.name,
                 [lab, "t_total", "p95"], raw2, sel + "; column t_total; p95 (linear)"),
        ]  # fmt: skip
        row = [load.gap_label(g).capitalize(), str(n), str(fails.get(float(g), 0)),
               fmt(med, "ms"), fmt(hi, "ms")]  # fmt: skip
        if ledger_ns is not None:
            est = (h["t_total"] - h["rsu_t_lookup"] + ledger_ns).to_numpy()
            ek = [lab, "t_total_with_ledger_estimate"]
            em = check(t3, [*ek, "median"], median(est))
            ep = check(t3, [*ek, "p95"], p95(est))
            esel = (f"{sel}; per handshake t_total − rsu_t_lookup + {ledger_ns:g} ns "
                    "(config/cited_constants.yaml caliper_getvehicle_latency)")  # fmt: skip
            cells += [
                Cell("B(a)", row_txt, "ledger estimate median", fmt(em, "ms"), "ms", em, t3.name,
                     [*ek, "median"], raw2, esel + "; median"),
                Cell("B(a)", row_txt, "ledger estimate p95", fmt(ep, "ms"), "ms", ep, t3.name,
                     [*ek, "p95"], raw2, esel + "; p95 (linear)"),
            ]  # fmt: skip
            row += [fmt(em, "ms"), fmt(ep, "ms")]
        a_rows.append(" & ".join(row) + r" \\")

    df = load.read_failover(e3)
    bg = load.read_bgload(e3)
    raw3 = [f"{e3.rel}/failover_joined.csv"]
    keys = ["detect_on_close", "rsu_b_background_rate", "hb_interval_ms", "hb_miss_count"]
    b_rows: list[str] = []
    totals = {"trials": 0, "failed": 0}
    last_doc = None
    section = {False: "Silent failure (only missed heartbeats count)",
               True: "Closed connection (a closed TCP connection also counts)"}  # fmt: skip
    for (doc, rate, hb, miss), g in df.groupby(keys, sort=True):
        if doc != last_doc:
            if last_doc is not None:
                b_rows.append(r"\midrule")
            b_rows.append(rf"\multicolumn{{9}}{{l}}{{\textit{{{section[bool(doc)]}}}}} \\")
            last_doc = doc
        k = f"{load.rate_label(rate)}|doc={bool(doc)}|hb={hb}|miss={miss}"
        load_lab = load.achieved_label(rate, bg)
        if t4.get("rsu_b_load", load.rate_label(rate), "label") != load_lab:
            raise TraceError(f"{t4.name}: RSU-B load label differs from bgload_rate*.json")
        ok = g[g["success"]]
        n = int(check(t4, [k, "n"], float(len(g))))
        nok = int(check(t4, [k, "ok"], float(len(ok))))
        det = check(t4, [k, "t_detect", "median"], median(ok["t_detect"].to_numpy()))
        rea = check(t4, [k, "t_handshake_b", "median"], median(ok["t_handshake_b"].to_numpy()))
        tot = check(t4, [k, "t_total", "median"], median(ok["t_total"].to_numpy()))
        tp = check(t4, [k, "t_total", "p95"], p95(ok["t_total"].to_numpy()))
        totals["trials"] += n
        totals["failed"] += n - nok
        sel = (f"rows detect_on_close == {bool(doc)}, rsu_b_background_rate == {rate:g}, "
               f"hb_interval_ms == {hb}, hb_miss_count == {miss}")  # fmt: skip
        sok = sel + ", success == 1"
        rt = f"E3 {'close' if doc else 'silent'}, {load_lab.removeprefix('RSU-B load ')}, " \
             f"hb {hb} ms, miss {miss}"  # fmt: skip
        cells += [
            Cell("B(b)", rt, "Trials", str(n), "count", n, t4.name, [k, "n"], raw3,
                 sel + "; row count"),
            Cell("B(b)", rt, "Failed", str(n - nok), "count", n - nok, t4.name, [k, "ok"],
                 raw3, sel + "; rows with success == 0 (Failed = n − ok of this summary cell)"),
            Cell("B(b)", rt, "t_detect median", fmt(det, "ms"), "ms", det, t4.name,
                 [k, "t_detect", "median"], raw3, sok + "; column t_detect; median"),
            Cell("B(b)", rt, "re-auth t_hs,B median", fmt(rea, "ms"), "ms", rea, t4.name,
                 [k, "t_handshake_b", "median"], raw3, sok + "; column t_handshake_b; median"),
            Cell("B(b)", rt, "t_total median", fmt(tot, "ms"), "ms", tot, t4.name,
                 [k, "t_total", "median"], raw3, sok + "; column t_total; median"),
            Cell("B(b)", rt, "t_total p95", fmt(tp, "ms"), "ms", tp, t4.name,
                 [k, "t_total", "p95"], raw3, sok + "; column t_total; p95 (linear)"),
        ]  # fmt: skip
        b_rows.append(" & ".join([
            _tex_escape(load_lab.removeprefix("RSU-B load ")), str(hb), str(miss), str(n),
            str(n - nok), fmt(det, "ms"), fmt(rea, "ms"), fmt(tot, "ms"), fmt(tp, "ms"),
        ]) + r" \\")  # fmt: skip
    if totals["trials"] != len(df) or totals["failed"] != int((~df["success"]).sum()):
        raise TraceError("E3 configuration rows do not add up to the raw trial count")
    lof = sorted(set(df["login_on_failover"].map(bool)))
    est_hdr = (["Ledger est.\\ median (ms)", "Ledger est.\\ p95 (ms)"]
               if ledger_ns is not None else [])  # fmt: skip
    fa = [
        LOCAL_STORE,
        "(a) E2: vehicle on the Pi, RSU-A on the laptop, Wi-Fi; $t_{total}$ = vehicle clock from "
        "the start of Step 1 to SK$'$ (OBU login and TCP connect not included); "
        + _warm_cold_tex(e2),
    ]
    if ledger_ns is not None:
        fa.append(
            "\\textbf{estimate}: per handshake, $t_{total}$ $-$ local lookup $+$ cited ledger "
            f"latency ({_tex_escape(cite)}); not a measurement"
        )
    fb = [
        "(b) E3: $t_{detect}$ = CTRL\\_KILL sent $\\to$ RSU-A declared failed; re-auth. "
        "$t_{hs,B}$ = Step 1 $\\to$ SK$'$ with RSU-B (as $t_{total}$ in (a)); $t_{total}$ = "
        "CTRL\\_KILL sent $\\to$ SK$'$ with RSU-B (detection, beacon look-up, TCP connect and "
        "re-auth.); all on the vehicle clock",
        f"OBU re-login on failover: {'yes' if lof == [True] else 'no' if lof == [False] else lof}",
        "Failed = trials without SK$'$ with RSU-B; failed trials are counted here and excluded "
        f"from every time statistic ({totals['failed']} of {totals['trials']} trials; causes in "
        "analysis/e3\\_failures.py)",
        "RSU-B load = background failover authentications against RSU-B from other vehicles, "
        "achieved rate with the offered rate in parentheses (D14); the load generator shares the "
        "Pi with the measured vehicle",
        "heartbeat, CTRL\\_KILL and the static beacon list are testbed additions",
        D4,
    ]
    used = [e2, e3]
    tex = _render(
        load.provenance(used, TOOL) + _summary_prov([t3, t4]),
        "tab:paper_B_handshake_failover",
        "Handshake (E2) and end-to-end failover (E3) on the testbed.",
        [
            r"\textit{(a) Failover handshake, vehicle (Pi) $\leftrightarrow$ RSU (laptop)}\par",
            r"\smallskip",
            r"\begin{tabular}{lrr" + "r" * (2 + len(est_hdr)) + "}",
            r"\toprule",
            " & ".join(
                [
                    "Condition",
                    "$n$",
                    "Failed",
                    "$t_{total}$ median (ms)",
                    "$t_{total}$ p95 (ms)",
                    *est_hdr,
                ]
            )
            + r" \\",  # fmt: skip
            r"\midrule",
            *a_rows,
            r"\bottomrule",
            r"\end{tabular}",
            r"\par\smallskip",
            rf"\parbox{{\linewidth}}{{\scriptsize {'; '.join(fa)}.}}",
            r"\par\bigskip",
            r"\textit{(b) End-to-end failover, one row per configuration}\par",
            r"\smallskip",
            r"\begin{tabular}{lrrrrrrrr}",
            r"\toprule",
            "RSU-B load & HB int.\\ (ms) & HB miss & Trials & Failed & $t_{detect}$ median (ms) & "
            r"Re-auth.\ $t_{hs,B}$ median (ms) & $t_{total}$ median (ms) & $t_{total}$ p95 (ms) \\",
            r"\midrule",
            *b_rows,
            r"\bottomrule",
            r"\end{tabular}",
        ],
        fb,
        wide=True,
        dry=load.is_dry_run(used),
    )
    facts = {
        "e3_trials": totals["trials"],
        "e3_failed": totals["failed"],
        "e2_failed": sum(fails.values()),
        "e3_login_on_failover": lof,
        "ledger": None if ledger_ns is None else {"ns": ledger_ns, "citation": cite},
    }
    return TableOut("TB_handshake_failover", tex, cells, used, [t3, t4], facts)


def _warm_cold_tex(e2: load.Run) -> str:
    p = e2.meta.get("params", {})
    per = p.get("handshakes_per_run_by_gap", {})
    parts = []
    for g in p.get("gap_ms", []):
        lab = load.gap_label(g)
        what = ("handshakes back to back" if float(g) == 0
                else f"untimed {float(g):g} ms idle sleep before every handshake")  # fmt: skip
        parts.append(f"{lab} = {what} ({per.get(str(g))} per run)")
    return "; ".join(parts)


# --- rendering ------------------------------------------------------------------------------------


def _summary_prov(ss: list[Summary]) -> list[str]:
    out = ["Summary inputs (every printed value is checked against these):"]
    out += [f"  {_rel(s.path)}  sha256 {s.sha256}" for s in ss]
    return out


def _render(
    prov: list[str],
    label: str,
    caption: str,
    body: list[str],
    notes: list[str],
    wide: bool,
    dry: bool,
) -> str:
    env = "table*" if wide else "table"
    banner = r"\textbf{DRY RUN --- not paper numbers.} " if dry else ""
    lines = [f"% {p}" for p in prov]
    lines += [
        "% Requires \\usepackage{booktabs}.",
        rf"\begin{{{env}}}[t]",
        r"\centering",
        r"\footnotesize",
        rf"\caption{{{banner}{caption}}}",
        rf"\label{{{label}}}",
        *body,
        r"\par\smallskip",
        rf"\parbox{{\linewidth}}{{\scriptsize {'; '.join(notes)}.}}",
        rf"\end{{{env}}}",
        "",
    ]
    return "\n".join(lines)


def _strip(s: str) -> str:
    for a, b in (
        (r"\,", " "),
        (r"\cdot ", "·"),
        (r"\cdot", "·"),
        ("--", "–"),
        ("$", ""),
        ("{", ""),
        ("}", ""),
    ):
        s = s.replace(a, b)
    return s


def _rel(p: Path) -> str:
    try:
        return str(Path(p).resolve().relative_to(load.REPO))
    except ValueError:
        return str(p)


# --- traceability document -----------------------------------------------------------------------


def render_doc(ta: TableOut, tb: TableOut, written: list[Path]) -> str:
    head, dirty = load.head_commit()
    e2 = tb.used[0]
    f = tb.facts
    md = [
        "# Paper numbers: traceability map",
        "",
        f"Generated by `{TOOL}`, do not edit by hand. Regenerate with `python {TOOL}`.",
        f"git HEAD when generated: `{head}`{' (+ uncommitted changes)' if dirty else ''}.",
        "",
        "Every number in Table A (`TA_primitives_steps.tex`) and Table B "
        "(`TB_handshake_failover.tex`) is listed below with the summary JSON cell it was taken "
        "from and the raw files and rows it was recomputed from. The generator stops if the two "
        "disagree, so a table cannot be written from an inconsistent summary.",
        "",
        "## Testbed substitution",
        "",
        "A local credential store (dict or SQLite) replaces the Hyperledger Fabric ledger lookup "
        "in every measured value. The only ledger-dependent numbers are the *ledger estimate* "
        "columns of Table B(a). They are estimates, not measurements: per handshake "
        "`t_total − rsu_t_lookup + L`, where `L` is the cited Caliper GetVehicle latency in "
        "`config/cited_constants.yaml` (D5)"
        + (
            f", citation: {f['ledger']['citation']}."
            if f["ledger"]
            else "; not configured, so the columns are left out."
        ),
        "",
        "## What warm and cold mean (E2, Table B(a); DECISIONS.md D14)",
        "",
    ]
    p = e2.meta.get("params", {})
    for g in p.get("gap_ms", []):
        lab = load.gap_label(g)
        if float(g) == 0:
            md.append(f"- **{lab}**: handshakes run back to back with no idle time between them "
                      f"(`gap_ms = {g}`).")  # fmt: skip
        else:
            md.append(f"- **{lab}**: an untimed {float(g):g} ms idle sleep precedes every "
                      f"handshake (`gap_ms = {g}`); the sleep is not timed.")  # fmt: skip
    md += [
        "",
        "Why both: in B-FAIL's network model the backup RSU is the neighbouring RSU serving its "
        "own region, so it is normally busy (warm); cold corresponds to a light-traffic region. "
        "Idle time slows every step on the macOS RSU host (most likely CPU clock ramp-down; "
        "the investigation is recorded in DECISIONS.md D14), so the condition matters; no "
        "artificial CPU spinning is used. E3 (Table B(b)) is not labelled warm/cold. Its "
        "conditions are named by the measured RSU-B background rate.",
        "",
        "## Failed trials",
        "",
        f"- E3: **{f['e3_failed']} of {f['e3_trials']}** failover trials did not establish SK' "
        "with RSU-B. They are **excluded from every timing statistic** in Table B(b) (medians "
        "and p95 are computed over trials with `success == 1` only) and are **counted** in the "
        "*Failed* column of their configuration. They are never dropped silently; "
        "`python analysis/e3_failures.py` breaks them down by cause, and `docs/E3_FAILURES.md` "
        "explains them. `analysis/tables.py` (T4) uses the same rule.",
        f"- E2: {f['e2_failed']} failed handshakes (meta.json `join.runs[*].vehicle_failed`).",
        "- E3 OBU re-login on failover (`login_on_failover`): "
        + ", ".join("yes" if v else "no" for v in f["e3_login_on_failover"])
        + " (all trials).",
        "",
        "## Definitions",
        "",
        "- Table A *n*: timed iterations pooled over all runs of the E1 run folder, one call "
        "per iteration.",
        "- Table A steps are the pure protocol functions without network: Step 1 = "
        "`C_vehicle_step1`, Steps 2–4 = `C_rsu_steps2_4` (dict store, includes the lookup), "
        "Step 5 = `C_vehicle_step5`.",
        "- Table B(a) `t_total`: vehicle clock, start of Step 1 → SK' (OBU login and TCP connect "
        "excluded).",
        "- Table B(b) `t_detect`: CTRL_KILL sent → RSU-A declared failed. *Re-auth.* = "
        "`t_handshake_b`: Step 1 → SK' with RSU-B (same definition as E2 `t_total`). `t_total`: "
        "CTRL_KILL sent → SK' with RSU-B (includes detection, beacon look-up, TCP connect and "
        "re-authentication). All on the vehicle clock (D6, D18).",
        "- Medians use `numpy.median`, p95 `numpy.percentile(·, 95)` with linear interpolation "
        "(same as `analysis/stats.py`); values are printed to 4 significant digits.",
        "",
        "## Inputs",
        "",
        "| Summary JSON | sha256 |",
        "|---|---|",
    ]
    for s in ta.summaries + tb.summaries:
        md.append(f"| `{_rel(s.path)}` | `{s.sha256}` |")
    md += ["", "| Raw run folder | Host role | Commit | Profile |", "|---|---|---|---|"]
    for r in ta.used + tb.used:
        md.append(f"| `{r.rel}` | {r.role} | `{str(r.commit)[:10]}` | {r.profile} |")
    md += ["", "Outputs: " + ", ".join(f"`{_rel(p)}`" for p in written) + ".", ""]
    for t, title in ((ta, "Table A"), (tb, "Table B")):
        md += [f"## {title} cell map", "",
               "| Table | Row | Column | Printed | Unit | Summary cell | Raw files "
               "| Raw selection |",
               "|---|---|---|---|---|---|---|---|"]  # fmt: skip
        for c in t.cells:
            sc = f"`{c.summary}` → `{' → '.join(c.key)}`" if c.summary else "—"
            md.append(
                f"| {c.table} | {_md(c.row)} | {_md(c.column)} | {c.printed} | {c.unit} | "
                f"{_md(sc)} | {_md(', '.join(f'`{x}`' for x in c.raw))} | {_md(c.selection)} |"
            )
        md.append("")
    return "\n".join(md)


def _md(s: str) -> str:
    return s.replace("|", "\\|")


# --- main -----------------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument(
        "--summary", default=str(SUMMARY_R1), help="summary folder (default summary_r1)"
    )
    ap.add_argument("--out", default=None, help="output folder (default: the summary folder)")
    ap.add_argument("--doc", default=str(DOC), help="traceability markdown (docs/PAPER_NUMBERS.md)")
    ap.add_argument("--raw", default=str(load.RAW), help="raw results root (default results/raw)")
    args = ap.parse_args(argv)
    folder = Path(args.summary)
    out = Path(args.out) if args.out else folder
    raw = Path(args.raw)
    try:
        t2, t3, t4 = (read_summary(folder, n) for n in (F_T2, F_T3, F_T4))
        ta = table_a(t2, raw)
        tb = table_b(t3, t4, raw)
    except (TraceError, load.JoinMismatchError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for t in (ta, tb):
        p = out / f"{t.name}.tex"
        p.write_text(t.tex)
        written.append(p)
    js = out / "paper_numbers.json"
    js.write_text(json.dumps({
        "generated_by": TOOL,
        "provenance": load.provenance(ta.used + tb.used, TOOL),
        "summaries": {s.name: s.sha256 for s in ta.summaries + tb.summaries},
        "facts": {**ta.facts, **tb.facts},
        "cells": [asdict(c) for c in ta.cells + tb.cells],
    }, indent=1, ensure_ascii=False))  # fmt: skip
    written.append(js)
    doc = Path(args.doc)
    doc.parent.mkdir(parents=True, exist_ok=True)
    doc.write_text(render_doc(ta, tb, written))
    print(
        f"checked {len(ta.cells) + len(tb.cells)} cells against the summary JSON and the raw runs"
    )
    for p in [*written, doc]:
        print(f"wrote {_rel(p)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
