"""Re-price operation counts with the testbed's measured primitive medians (ESTIMATE, not measured).

    re-priced cost(scheme, entity, phase) = Σ count(symbol) × median(symbol on the entity's host)

- Counts: ``data/scheme_op_counts.yaml``. Compared schemes' counts are filled in by the author;
  any "TODO" leaves that entity/phase UNPRICED (listed, never guessed). B-FAIL's counts are
  INSTRUMENTED: one real handshake under ``bfail.instrument.counting()``
  (analysis/check_consistency.op_counts, pure protocol functions untouched).
- Entities and hosts: vehicle → OBU host (Raspberry Pi), rsu → RSU host (laptop). Phases:
  initial and failover. One row per (scheme, entity, phase); nothing is averaged or summed across
  schemes, entities or phases.
- B-FAIL phases (instrumented): failover = Steps 1+5 (vehicle) / Steps 2–4 (RSU), without OBU
  re-login (the reported E3 setting); initial = OBU login + the same handshake (as the E3 trial's
  handshake with RSU-A). B-FAIL is priced twice: with its fixed/variable-base split, and with every
  scalar multiplication priced as the unsplit ``Tecm`` symbol (the like-for-like basis for counts
  that do not split Tecm).
- Costs: ``primitive_costs`` in the YAML maps each symbol to one E1 (``primitives``) or E1b
  (``primitives_cmp``) raw row. E1 = the runs behind
  ``results/summary_r1/stats_T2_primitives.json``; E1b = the newest kept ``primitives_cmp`` run
  per host. A symbol without a measured row on the host leaves the cost unpriced.
- Also reports (1) primitive coverage: every symbol used by any scheme and whether it is measured
  on each host, with n and library versions; (2) every place where B-FAIL's instrumented counts
  differ from ``paper_table_iv`` in the YAML (skipped while that is TODO).

Outputs (default results/summary_r1/): reprice_estimate.json, reprice_estimate.tex; text on stdout.
Exit 2 on an invalid YAML (unknown symbol, non-integer count) or an untraceable E1 input.

Usage:  python analysis/reprice.py [--counts data/scheme_op_counts.yaml] [--out DIR] [--raw DIR]
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import load
import numpy as np
import paper_tables
import yaml
from stats import sig4
from tables import _tex_escape

TOOL = "analysis/reprice.py"
COUNTS = load.REPO / "data" / "scheme_op_counts.yaml"
ENTITY_HOST = {"vehicle": "pi", "rsu": "laptop"}
ENTITIES = ("vehicle", "rsu")
PHASES = ("initial", "failover")
INSTRUMENTED_OPS = ("Th", "Tecm_fixed", "Tecm_var", "Teca")  # what bfail.instrument counts
LIBS = ("pycryptodome", "gmpy2", "gmpy2_backend", "hashlib_openssl", "sqlite3",
        "py_arkworks_bls12381")  # fmt: skip
ESTIMATE_NOTE = (
    "RE-PRICED ESTIMATE = operation count x measured E1/E1b median on the entity's host; not a "
    "measured protocol time. DECISIONS.md ('Operation counts are an internal check only') needs "
    "a new decision before any of this is used in the paper."
)


class CountsError(ValueError):
    """data/scheme_op_counts.yaml is malformed (unknown symbol, bad count)."""


def is_todo(v: Any) -> bool:
    return v is None or (isinstance(v, str) and "TODO" in v)


def _get2(d: Any, a: str, b: str) -> Any:
    """d[a][b] if both levels are mappings, else None (a TODO block)."""
    inner = d.get(a) if isinstance(d, dict) else None
    return inner.get(b) if isinstance(inner, dict) else None


Counts = dict[str, int]


def validate_counts(c: Any, where: str, symbols: set[str]) -> Counts | None:
    """None for TODO; a {symbol: int ≥ 0} mapping otherwise; CountsError for anything else."""
    if is_todo(c):
        return None
    if not isinstance(c, dict):
        raise CountsError(f"{where}: expected a mapping {{symbol: count}} or TODO, got {c!r}")
    out: Counts = {}
    for k, v in c.items():
        if k not in symbols:
            raise CountsError(f"{where}: unknown symbol {k!r} (add it to primitive_costs)")
        if is_todo(v):
            raise CountsError(f"{where}: {k} is TODO; mark the whole block TODO instead")
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise CountsError(f"{where}: count of {k} must be a non-negative integer, got {v!r}")
        if v:
            out[str(k)] = v
    return out


# --- costs ----------------------------------------------------------------------------------------


@dataclass
class Cost:
    symbol: str
    role: str
    median_ns: float | None
    n: int
    source: str  # "<run folder> primitive|param" or the reason it is not measured
    libs: dict[str, str] = field(default_factory=dict)
    via: str = ""  # price_as target, if any


class CostBook:
    def __init__(self, spec: dict[str, Any], runs: dict[tuple[str, str], load.Run]) -> None:
        self.spec = spec
        self.runs = runs  # (experiment, role) -> run
        self._df: dict[tuple[str, str], Any] = {}

    def symbols(self) -> set[str]:
        return set(self.spec)

    def cost(self, symbol: str, role: str, _depth: int = 0) -> Cost:
        s = self.spec.get(symbol)
        if s is None:
            return Cost(symbol, role, None, 0, "UNKNOWN symbol (not in primitive_costs)")
        if is_todo(s):
            return Cost(symbol, role, None, 0, "TODO: no agreed definition (DECISIONS.md D7)")
        if "price_as" in s:
            if _depth > 4:
                raise CountsError(f"price_as cycle at {symbol}")
            c = self.cost(str(s["price_as"]), role, _depth + 1)
            return Cost(symbol, role, c.median_ns, c.n, c.source, c.libs, str(s["price_as"]))
        exp, prim, param = str(s["experiment"]), str(s["primitive"]), str(s.get("param", ""))
        run = self.runs.get((exp, role))
        if run is None:
            return Cost(symbol, role, None, 0, f"not measured: no kept {exp} run on the {role}")
        key = (exp, role)
        if key not in self._df:
            self._df[key] = load.read_primitives(run)
        df = self._df[key]
        m = df[(df["primitive"] == prim) & (df["param"].astype(str) == param)]
        if m.empty:
            return Cost(symbol, role, None, 0, f"not measured: {run.rel} has no {prim}|{param}")
        lib = run.meta.get("host", {}).get("libraries", {})
        return Cost(symbol, role, float(np.median(m["ns"].to_numpy(dtype=float))), len(m),
                    f"{run.rel} {prim}|{param}", {k: str(lib.get(k)) for k in LIBS})  # fmt: skip


def cost_runs(raw: Path, summary: Path) -> dict[tuple[str, str], load.Run]:
    """E1 = the runs behind summary_r1's T2 (traceable to Table A); E1b = newest kept per host."""
    t2 = paper_tables.read_summary(summary, paper_tables.F_T2)
    out = {("primitives", r.role): r for r in paper_tables.input_runs(t2, raw)}
    for r in load.select(load.discover(raw, ["primitives_cmp"]), "primitives_cmp"):
        cur = out.get(("primitives_cmp", r.role))
        if cur is None or r.stamp > cur.stamp:
            out[("primitives_cmp", r.role)] = r
    return out


# --- B-FAIL instrumented counts -------------------------------------------------------------------


def bfail_instrumented() -> dict[str, dict[str, Counts]]:
    """{entity: {phase: counts}} from one instrumented handshake (Th/Tecm_fixed/Tecm_var/Teca)."""
    import check_consistency  # imports bfail (src/) and runs the pure protocol functions

    c = check_consistency.op_counts()

    def add(*steps: str) -> Counts:
        tot = {k: sum(getattr(c[s][0], k) for s in steps) for k in INSTRUMENTED_OPS}
        return {k: v for k, v in tot.items() if v}

    veh_fail = add("C_vehicle_step1", "C_vehicle_step5")
    return {
        "vehicle": {"initial": add("C_login", "C_vehicle_step1", "C_vehicle_step5"),
                    "failover": veh_fail},
        "rsu": {"initial": add("C_rsu_steps2_4"), "failover": add("C_rsu_steps2_4")},
    }  # fmt: skip


def collapse_tecm(c: Counts) -> Counts:
    out = {k: v for k, v in c.items() if k not in ("Tecm_fixed", "Tecm_var")}
    t = c.get("Tecm_fixed", 0) + c.get("Tecm_var", 0)
    if t:
        out["Tecm"] = t
    return out


# --- pricing --------------------------------------------------------------------------------------


@dataclass
class Row:
    scheme: str
    pricing: str
    entity: str
    phase: str
    role: str
    counts: Counts | None
    total_ns: float | None
    missing: list[str]
    terms: list[dict[str, Any]]


Priced = tuple[Optional[float], list[str], list[dict[str, Any]]]


def price(book: CostBook, counts: Counts | None, role: str) -> Priced:
    """(total ns or None if any symbol is unpriced, missing reasons, per-term detail)."""
    if counts is None:
        return None, ["counts are TODO"], []
    total, missing, terms = 0.0, [], []
    for sym, k in sorted(counts.items()):
        c = book.cost(sym, role)
        terms.append({"symbol": sym, "count": k, "median_ns": c.median_ns, "n": c.n,
                      "source": c.source, "price_as": c.via, "libraries": c.libs})  # fmt: skip
        if c.median_ns is None:
            missing.append(f"{sym}: {c.source}")
        else:
            total += k * c.median_ns
    return (None if missing else total), missing, terms


def counts_expr(c: Counts | None) -> str:
    if c is None:
        return "TODO"
    return " + ".join(f"{v} {k}" for k, v in sorted(c.items())) or "0"


def build_rows(
    cfg: dict[str, Any], book: CostBook, inst: dict[str, dict[str, Counts]]
) -> list[Row]:
    rows: list[Row] = []
    syms = book.symbols()
    for name, s in (cfg.get("schemes") or {}).items():
        variants: list[tuple[str, dict[str, dict[str, Counts | None]]]] = []
        if s.get("counts") == "instrumented":
            variants.append(("instrumented, fixed/variable-base split", inst))
            variants.append(("instrumented, every Tecm priced as Tecm",
                             {e: {p: collapse_tecm(c) for p, c in ph.items()}
                              for e, ph in inst.items()}))  # fmt: skip
        else:
            blk = s.get("counts")
            table = {
                e: {p: validate_counts(_get2(blk, e, p), f"{name}.{e}.{p}", syms) for p in PHASES}
                for e in ENTITIES
            }
            variants.append(("counts from data/scheme_op_counts.yaml", table))
        for pricing, table in variants:
            for e in ENTITIES:
                for p in PHASES:
                    c = table[e][p]
                    role = ENTITY_HOST[e]
                    total, missing, terms = price(book, c, role)
                    rows.append(Row(str(name), pricing, e, p, role, c, total, missing, terms))
    return rows


# --- Table IV diff --------------------------------------------------------------------------------


def table_iv_diff(cfg: dict[str, Any], inst: dict[str, dict[str, Counts]], syms: set[str]
                  ) -> list[str]:  # fmt: skip
    """Lines describing every difference between instrumented and paper_table_iv counts."""
    b = (cfg.get("schemes") or {}).get("B-FAIL") or {}
    paper = b.get("paper_table_iv")
    out: list[str] = []
    for e in ENTITIES:
        for p in PHASES:
            pc = validate_counts(_get2(paper, e, p), f"B-FAIL.paper_table_iv.{e}.{p}", syms)
            if pc is None:
                out.append(f"{e}/{p}: not compared (paper_table_iv is TODO)")
                continue
            ic = inst[e][p]
            if "Tecm" in pc and not {"Tecm_fixed", "Tecm_var"} & set(pc):
                ic = collapse_tecm(ic)
            diffs = []
            for sym in sorted(set(pc) | set(ic)):
                a, i = pc.get(sym, 0), ic.get(sym, 0)
                if a != i:
                    why = ("" if sym in INSTRUMENTED_OPS or sym == "Tecm"
                           else " (not counted by bfail.instrument: only "
                           + "/".join(INSTRUMENTED_OPS) + ")")  # fmt: skip
                    diffs.append(f"{sym}: Table IV {a}, instrumented {i}{why}")
            out.append(f"{e}/{p}: " + ("identical" if not diffs else "; ".join(diffs)))
    return out


# --- coverage -------------------------------------------------------------------------------------


def coverage(book: CostBook, rows: list[Row]) -> list[dict[str, Any]]:
    used: dict[str, set[str]] = {}
    for r in rows:
        for s in r.counts or {}:
            used.setdefault(s, set()).add(r.scheme)
    out = []
    for sym in sorted(book.symbols() | set(used)):
        ent: dict[str, Any] = {"symbol": sym, "used_by": sorted(used.get(sym, set()))}
        for role in ("pi", "laptop"):
            c = book.cost(sym, role)
            ent[role] = {"median_ns": c.median_ns, "n": c.n, "source": c.source,
                         "price_as": c.via, "libraries": c.libs}  # fmt: skip
        out.append(ent)
    return out


# --- rendering ------------------------------------------------------------------------------------


def render_txt(rows: list[Row], cov: list[dict[str, Any]], diff: list[str]) -> str:
    L = [ESTIMATE_NOTE, "", "Re-priced cost per scheme / entity / phase (ms; no averages):"]
    for r in rows:
        v = sig4(r.total_ns / 1e6) if r.total_ns is not None else "UNPRICED"
        L.append(f"  {r.scheme:16s} [{r.pricing}] {r.entity:7s} {r.phase:8s} on {r.role:6s} "
                 f"{v:>9s}  = {counts_expr(r.counts)}")  # fmt: skip
        for m in r.missing:
            L.append(f"      missing: {m}")
    L += ["", "Primitive coverage (median µs / n per host):"]
    for c in cov:
        cells = []
        for role in ("pi", "laptop"):
            x = c[role]
            cells.append(f"{role} " + (f"{sig4(x['median_ns'] / 1e3)} µs n={x['n']}"
                                       if x["median_ns"] is not None else x["source"]))  # fmt: skip
        via = f" (priced as {c['pi']['price_as']})" if c["pi"]["price_as"] else ""
        L.append(f"  {c['symbol']:18s}{via} used by {c['used_by'] or '-'}: " + " | ".join(cells))
    L += ["", "B-FAIL instrumented counts vs paper Table IV (data/scheme_op_counts.yaml):"]
    L += [f"  {d}" for d in diff]
    return "\n".join(L)


def render_tex(rows: list[Row], prov: list[str]) -> str:
    body = []
    for r in rows:
        v = sig4(r.total_ns / 1e6) if r.total_ns is not None else "---"
        expr = _tex_escape(counts_expr(r.counts))
        body.append(" & ".join([_tex_escape(r.scheme), _tex_escape(r.pricing), r.entity, r.phase,
                                r.role, expr, v]) + r" \\")  # fmt: skip
    lines = [f"% {p}" for p in prov] + [f"% {ESTIMATE_NOTE}"] + [
        r"\begin{table*}[t]", r"\centering", r"\footnotesize",
        r"\caption{\textbf{Estimate:} operation counts re-priced with the testbed's measured "
        r"primitive medians (vehicle on the OBU, RSU on the RSU host).}",
        r"\label{tab:reprice_estimate}",
        r"\begin{tabular}{lllllll}", r"\toprule",
        r"Scheme & Pricing & Entity & Phase & Host & Operation counts & Re-priced (ms) \\",
        r"\midrule", *body, r"\bottomrule", r"\end{tabular}", r"\par\smallskip",
        r"\parbox{\linewidth}{\scriptsize Re-priced = $\sum$ count $\times$ median of the "
        r"symbol's E1/E1b row on that host; not a measured protocol time; `---': counts TODO or a "
        r"symbol not measured on that host (listed in reprice\_estimate.json); no average over "
        r"schemes. Testbed: a local credential store replaces the Hyperledger Fabric ledger "
        r"lookup.}",
        r"\end{table*}", "",
    ]  # fmt: skip
    return "\n".join(lines)


# --- main -----------------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--counts", default=str(COUNTS))
    ap.add_argument("--summary", default=str(paper_tables.SUMMARY_R1))
    ap.add_argument("--out", default=None, help="output folder (default: the summary folder)")
    ap.add_argument("--raw", default=str(load.RAW))
    args = ap.parse_args(argv)
    try:
        cfg = yaml.safe_load(Path(args.counts).read_text()) or {}
        spec = cfg.get("primitive_costs") or {}
        runs = cost_runs(Path(args.raw), Path(args.summary))
        book = CostBook(spec, runs)
        inst = bfail_instrumented()
        rows = build_rows(cfg, book, inst)
        diff = table_iv_diff(cfg, inst, book.symbols())
        cov = coverage(book, rows)
    except (CountsError, paper_tables.TraceError, load.JoinMismatchError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    used = sorted(runs.values(), key=lambda r: r.rel)
    prov = load.provenance(used, TOOL) + [f"Counts: {paper_tables._rel(Path(args.counts))}"]
    print(render_txt(rows, cov, diff))
    out = Path(args.out) if args.out else Path(args.summary)
    out.mkdir(parents=True, exist_ok=True)
    (out / "reprice_estimate.tex").write_text(render_tex(rows, prov))
    (out / "reprice_estimate.json").write_text(json.dumps({
        "generated_by": TOOL, "note": ESTIMATE_NOTE, "provenance": prov,
        "dry_run": load.is_dry_run(used),
        "entity_host": ENTITY_HOST,
        "bfail_instrumented_counts": inst,
        "rows": [r.__dict__ for r in rows],
        "coverage": cov,
        "table_iv_diff": diff,
    }, indent=1, ensure_ascii=False))  # fmt: skip
    print(f"\nwrote {paper_tables._rel(out / 'reprice_estimate.tex')}, "
          f"{paper_tables._rel(out / 'reprice_estimate.json')}")  # fmt: skip
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
