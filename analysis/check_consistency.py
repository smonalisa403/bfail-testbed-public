"""INTERNAL sanity check — NOT a paper output (DECISIONS.md, "Operation counts ...").

O4 / D13: the implementation's affine conversions (Tconv) and infinity checks (Tinf) are counted
per step by hooking pycryptodome inside this check only (bfail.instrument is untouched) and added
as conv × Tconv + inf × Tinf, using the E1 rows of the same run.

For every composite step measured in E1 (C_login, C_vehicle_step1, C_rsu_step2/3/4, C_rsu_steps2_4,
C_vehicle_step5) it prints
    predicted = Σ (operation count × primitive median)      vs.      measured composite median
Operation counts are NOT typed in: they are taken by running one real handshake under
``bfail.instrument.counting()`` (the pure protocol functions, untouched). Primitive medians come
from the same E1 run: Th = SHA-256 over 64 B (headline size), Tecm_fixed (k·G), Tecm_var (k·P),
Teca, and Tlookup (dict) for Step-2. Work the counter does not see (modular arithmetic,
encodings, point conversions, timestamp checks) makes the measured value larger; the ratio is
printed against a stated tolerance.

Prints only; writes nothing. Also lists excluded runs (via load.discover) and run warnings.

Usage:  python analysis/check_consistency.py [--raw DIR] [--run DIR ...] [--tolerance 0.25]
"""

from __future__ import annotations

import argparse
import secrets
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import load
import numpy as np

SRC = load.REPO / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from Crypto.PublicKey._point import EccPoint  # noqa: E402

from bfail import encoding, params, protocol  # noqa: E402
from bfail.encoding import id_from_name  # noqa: E402
from bfail.instrument import OpCounts, counting  # noqa: E402

T0 = 1_795_000_000  # any whole-second timestamp; pure functions, freshness passes with now = T1
DELTA_T = 2
PIN = "4821"
STEPS = ("C_login", "C_vehicle_step1", "C_rsu_step2", "C_rsu_step3", "C_rsu_step4",
         "C_vehicle_step5")  # fmt: skip
OPS = ("Th", "Tecm_fixed", "Tecm_var", "Teca")


@dataclass
class ImplCounts:
    """Implementation work the paper's count does not include (O4 / D13)."""

    conv: int = 0  # affine conversions (pycryptodome get_xy: one field inversion each)
    inf: int = 0  # infinity checks against the shared constant
    lib_inf: int = 0  # library is_point_at_infinity() (builds EccPoint(0, 0)); expected 0


@contextmanager
def impl_counting() -> Iterator[ImplCounts]:
    """Count conversions and infinity checks by hooking pycryptodome's EccPoint (check only)."""
    c = ImplCounts()
    o_get, o_eq, o_inf = EccPoint._get_xy_bytes, EccPoint.__eq__, EccPoint.is_point_at_infinity
    inside_lib_inf = [0]

    def get(self: EccPoint) -> Any:
        c.conv += 1
        return o_get(self)

    def eq(self: EccPoint, other: object) -> bool:
        if not inside_lib_inf[0] and (other is encoding.INFINITY or self is encoding.INFINITY):
            c.inf += 1
        return o_eq(self, other)

    def lib_inf(self: EccPoint) -> bool:
        c.lib_inf += 1
        inside_lib_inf[0] += 1
        try:
            return o_inf(self)
        finally:
            inside_lib_inf[0] -= 1

    EccPoint._get_xy_bytes, EccPoint.__eq__ = get, eq  # type: ignore[method-assign]
    EccPoint.is_point_at_infinity = lib_inf  # type: ignore[method-assign]
    try:
        yield c
    finally:
        EccPoint._get_xy_bytes, EccPoint.__eq__ = o_get, o_eq  # type: ignore[method-assign]
        EccPoint.is_point_at_infinity = o_inf  # type: ignore[method-assign]


def _scalar() -> int:
    return secrets.randbelow(params.q - 1) + 1


def op_counts() -> dict[str, tuple[OpCounts, ImplCounts]]:
    """Paper-operation and implementation counts per composite step, from one real handshake.

    Called exactly as bench/primitives.py calls them (PU_R with precomputed encodings, D13).
    """
    ra = protocol.ra_init(_scalar())
    rsu, _ = protocol.register_rsu(ra, id_from_name("RSU-B"), _scalar(), T0)
    id_v = secrets.token_bytes(params.ID_LEN)
    obu, rec = protocol.register_vehicle(
        ra, id_v, _scalar(), PIN, secrets.token_bytes(params.R1_LEN)
    )
    store = {id_v: rec}
    s_i = _scalar()
    calls: dict[str, Callable[[dict[str, Any]], Any]] = {
        "C_login": lambda v: protocol.obu_login(obu, id_v, PIN),
        "C_vehicle_step1": lambda v: protocol.vehicle_step1(v["C_login"], rsu.pu_r_enc,
                                                            _scalar(), T0),
        "C_rsu_step2": lambda v: protocol.rsu_step2(rsu, v["C_vehicle_step1"][0], T0, DELTA_T,
                                                    store),
        "C_rsu_step3": lambda v: protocol.rsu_step3(rsu, v["C_vehicle_step1"][0],
                                                    v["C_rsu_step2"]),
        "C_rsu_step4": lambda v: protocol.rsu_step4(rsu, v["C_rsu_step3"], s_i, T0),
        "C_vehicle_step5": lambda v: protocol.vehicle_step5(v["C_vehicle_step1"][1],
                                                            v["C_rsu_step4"][0], T0, DELTA_T),
    }  # fmt: skip
    vals: dict[str, Any] = {}
    out: dict[str, tuple[OpCounts, ImplCounts]] = {}
    for name in STEPS:
        with counting() as oc, impl_counting() as ic:
            vals[name] = calls[name](vals)
        out[name] = (oc, ic)
    if vals["C_rsu_step4"][1] != vals["C_vehicle_step5"]:
        raise SystemExit("instrumented handshake did not agree on SK — check aborted")
    rs = [out[k] for k in ("C_rsu_step2", "C_rsu_step3", "C_rsu_step4")]
    out["C_rsu_steps2_4"] = (
        OpCounts(*(sum(getattr(o, f) for o, _ in rs) for f in OPS)),
        ImplCounts(*(sum(getattr(i, f) for _, i in rs) for f in ("conv", "inf", "lib_inf"))),
    )
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    load.add_common_args(ap)
    ap.add_argument("--tolerance", type=float, default=0.25, help="|measured/predicted − 1| limit")
    args = ap.parse_args(argv)
    print("INTERNAL CHECK — not a paper output (DECISIONS.md)\n")
    runs = load.discover(Path(args.raw))
    prim = load.select(runs, "primitives", None, args.run)
    load.print_warnings(prim)
    if not prim:
        print("no kept primitives (E1) run — nothing to check")
        return 1
    counts = op_counts()
    outside = 0
    for run in prim:
        df = load.read_primitives(run)

        def med(name: str, param: str | None = None, df=df) -> float | None:  # noqa: ANN001
            m = df[df["primitive"] == name]
            if param is not None:
                m = m[m["param"].astype(str) == param]
            return float(np.median(m["ns"])) if not m.empty else None

        unit = {"Th": med("Th", "64B"), "Tecm_fixed": med("Tecm_fixed"),
                "Tecm_var": med("Tecm_var"), "Teca": med("Teca")}  # fmt: skip
        if any(v is None for v in unit.values()):
            print(f"{run.rel}: a paper primitive is missing — skipped")
            continue
        conv, inf = med("Tconv"), med("Tinf")
        has_impl = conv is not None and inf is not None
        lookup_rows = df[
            (df["primitive"] == "Tlookup") & df["param"].astype(str).str.startswith("dict")
        ]
        lookup = float(np.median(lookup_rows["ns"])) if not lookup_rows.empty else 0.0
        print(f"\n{run.rel}  [{run.role}, profile {run.profile}]")
        print("medians (µs): " + ", ".join(f"{k} {v / 1e3:.4g}" for k, v in unit.items())
              + f", Tlookup(dict) {lookup / 1e3:.4g}"
              + (f", Tconv {conv / 1e3:.4g}, Tinf {inf / 1e3:.4g}" if has_impl
                 else "; Tconv/Tinf rows missing (E1 run older than O4)"))  # fmt: skip
        print("pred_ops = paper operations (+ lookup in Step-2); "
              "pred_impl = pred_ops + conv × Tconv + inf × Tinf; "
              f"verdict on pred_impl, tolerance ±{args.tolerance:.0%}")  # fmt: skip
        hdr = (f"{'composite':18s} {'Th':>3s} {'kG':>3s} {'kP':>3s} {'P+Q':>3s} {'conv':>4s} "
               f"{'inf':>3s} {'pred_ops':>9s} {'pred_impl':>9s} {'measured':>9s} {'ratio':>6s}"
               "  verdict")  # fmt: skip
        print(hdr + "\n" + "-" * len(hdr))
        for name, (c, ic) in counts.items():
            m = med(name)
            if m is None:
                continue
            pred = sum(getattr(c, k) * v for k, v in unit.items())  # type: ignore[operator]
            if name in ("C_rsu_step2", "C_rsu_steps2_4"):
                pred += lookup
            pred_i = pred + ic.conv * conv + ic.inf * inf if has_impl else pred  # type: ignore[operator]
            ratio = m / pred_i if pred_i else float("nan")
            ok = abs(ratio - 1) <= args.tolerance
            outside += not ok
            print(f"{name:18s} {c.Th:3d} {c.Tecm_fixed:3d} {c.Tecm_var:3d} {c.Teca:3d} "
                  f"{ic.conv:4d} {ic.inf:3d} {pred / 1e3:9.4g} {pred_i / 1e3:9.4g} {m / 1e3:9.4g} "
                  f"{ratio:6.3f}  {'within' if ok else 'OUTSIDE'}"
                  + (f"  (library inf checks: {ic.lib_inf})" if ic.lib_inf else ""))  # fmt: skip
        tot = OpCounts()
        for k in ("C_vehicle_step1", "C_vehicle_step5"):
            for f in OPS:
                setattr(tot, f, getattr(tot, f) + getattr(counts[k][0], f))
        r = counts["C_rsu_steps2_4"][0]
        print(f"op counts (instrumented): vehicle {tot.Th} Th / {tot.Tecm} Tecm / {tot.Teca} Teca; "
              f"RSU {r.Th} / {r.Tecm} / {r.Teca}; login {counts['C_login'][0].Th} Th")  # fmt: skip
    print(f"\n{outside} composite(s) outside tolerance")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
