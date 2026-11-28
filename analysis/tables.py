"""LaTeX tables for the testbed section (docs/METHODOLOGY.md, "Analysis outputs").

Writes ``results/summary/``:
  T1_setup.tex                    hosts, software versions, link (from meta.json)
  T2_primitives.tex               E1: Pi | laptop × (median, mean ± sd, p95), µs
  T3_handshake_<role>.tex         E2: per-step breakdown, vehicle and RSU, µs
  T4_failover_<role>.tex          E3: per (detect_on_close, hb_interval, hb_miss), ms
  T5a_storm.tex, T5b_store_scale.tex, T5c_throughput.tex   E4 scalability
  T5d_load_latency.tex            E4d: probe latency and RSU step times vs offered load (D14)
  stats_<table>.json              every statistic behind each table (incl. 95 % CI, run-to-run CV)
<role> = host role of the vehicle-side run (``pi`` or ``laptop``).

booktabs, 4 significant digits, units in headers. Every file starts with a provenance comment (git
HEAD + input run folders) and carries a DRY RUN banner when any input is not a ``full`` profile run.
"With ledger (estimate)" columns use ``config/cited_constants.yaml`` (D5); empty value → warning and
the column is left out. Text renderings of every table are printed to stdout.

Usage:  python analysis/tables.py [--raw DIR] [--out DIR] [--run DIR ...]
"""

from __future__ import annotations

import argparse
import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import load
import numpy as np
import pandas as pd
import yaml
from stats import sig4, summarize

CITED = load.REPO / "config" / "cited_constants.yaml"

ASSUMPTIONS = [
    r"Testbed: a local credential store replaces the Hyperledger Fabric ledger lookup",
    r"testbed assumption (D4): the OBU also stores $PU_V$ and $\sigma_V$",
    r"authenticity of $PU_R$ is assumed (static beacon list)",
    r"storm (E4a): each vehicle's MSG1 is precomputed inside $\Delta T$ (D12)",
]
ASSUMPTIONS_TXT = [
    "local credential store replaces the ledger",
    "OBU stores PU_V and sigma_V (D4)",
    "PU_R authenticity assumed",
    "storm MSG1 precomputed inside delta-T (D12)",
]

NS = {"ns": 1.0, "µs": 1e3, "ms": 1e6, "s": 1e9}


# --- table model + renderers ---------------------------------------------------------------------


@dataclass
class Table:
    name: str
    caption: str
    header: list[str]  # LaTeX header cells (units included)
    rows: list[list[str]]
    align: str
    used: list[load.Run]
    extra_notes: list[str] = field(default_factory=list)
    sections: dict[int, str] = field(
        default_factory=dict
    )  # row index -> section title before it
    header_txt: list[str] | None = None


def _tex_escape(s: str) -> str:
    return (
        s.replace("_", r"\_")
        .replace("%", r"\%")
        .replace("&", r"\&")
        .replace("#", r"\#")
    )


def render_tex(t: Table, tool: str = "analysis/tables.py") -> str:
    prov = load.provenance(t.used, tool)
    dry = load.is_dry_run(t.used)
    notes = "; ".join(ASSUMPTIONS + t.extra_notes) + "."
    banner = r"\textbf{DRY RUN --- not paper numbers.} " if dry else ""
    lines = [f"% {p}" for p in prov]
    lines += [
        r"\begin{table}[t]",
        r"\centering",
        r"\footnotesize",
        rf"\caption{{{banner}{t.caption}}}",
        rf"\label{{tab:{t.name}}}",
        rf"\begin{{tabular}}{{{t.align}}}",
        r"\toprule",
        " & ".join(t.header) + r" \\",
        r"\midrule",
    ]
    for i, row in enumerate(t.rows):
        if i in t.sections:
            if i:
                lines.append(r"\midrule")
            lines.append(
                rf"\multicolumn{{{len(t.header)}}}{{l}}{{\textit{{{t.sections[i]}}}}} \\"
            )
        lines.append(" & ".join(row) + r" \\")
    lines += [
        r"\bottomrule",
        r"\end{tabular}",
        r"\par\smallskip",
        rf"\parbox{{\linewidth}}{{\scriptsize {notes}}}",
        r"\end{table}",
        "",
    ]
    return "\n".join(lines)


def render_txt(t: Table) -> str:
    hdr = t.header_txt or [_strip_tex(h) for h in t.header]
    body = [[_strip_tex(c) for c in r] for r in t.rows]
    widths = (
        [max(len(x) for x in col) for col in zip(hdr, *body)]
        if body
        else [len(h) for h in hdr]
    )
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    out = []
    if load.is_dry_run(t.used):
        out.append("*** DRY RUN — not paper numbers ***")
    out += [
        f"{t.name}: {_strip_tex(t.caption)}",
        fmt.format(*hdr),
        "-" * (sum(widths) + 2 * len(widths)),
    ]
    for i, r in enumerate(body):
        if i in t.sections:
            out.append(f"[{_strip_tex(t.sections[i])}]")
        out.append(fmt.format(*r))
    out.append(
        "Notes: " + "; ".join(ASSUMPTIONS_TXT + [_strip_tex(n) for n in t.extra_notes])
    )
    out.append("Inputs: " + ", ".join(r.rel for r in t.used))
    return "\n".join(out)


def _strip_tex(s: str) -> str:
    rep = {
        r"\pm": "±",
        r"\%": "%",
        r"\_": "_",
        r"$": "",
        r"\textbf{": "",
        r"\textit{": "",
        r"\mu": "µ",
        r"\cdot": "·",
        r"\times": "×",
        r"\to": "→",
        r"\,": " ",
        r"\sigma": "sigma",
        r"\Delta": "Delta-",
        "{": "",
        "}": "",
        "--": "-",
        r"\#": "#",
    }
    for a, b in rep.items():
        s = s.replace(a, b)
    return s


def write(t: Table, out: Path, stats_blob: dict[str, Any]) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    tex = out / f"{t.name}.tex"
    tex.write_text(render_tex(t))
    js = out / f"stats_{t.name}.json"
    js.write_text(
        json.dumps(
            {
                "provenance": load.provenance(t.used, "analysis/tables.py"),
                "dry_run": load.is_dry_run(t.used),
                "stats": stats_blob,
            },
            indent=1,
            default=_json_default,
        )
    )
    print("\n" + render_txt(t))
    return [tex, js]


def _json_default(o: Any) -> Any:
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return None if math.isnan(o) else float(o)
    return str(o)


def _clean(d: dict[str, float]) -> dict[str, Any]:
    return {
        k: (None if isinstance(v, float) and math.isnan(v) else v) for k, v in d.items()
    }


# --- helpers -------------------------------------------------------------------------------------


def pm(s: dict[str, float], scale: float) -> str:
    return f"{sig4(s['mean'] / scale)} $\\pm$ {sig4(s['sd'] / scale)}"


def cited_ledger_ns() -> tuple[float | None, str]:
    """Caliper GetVehicle latency in ns from cited_constants.yaml (D5), or None with a warning."""
    if not CITED.exists():
        print(f"WARNING: {CITED} missing — 'with ledger (estimate)' columns left out")
        return None, ""
    d = (yaml.safe_load(CITED.read_text()) or {}).get(
        "caliper_getvehicle_latency"
    ) or {}
    v, unit = d.get("value"), str(d.get("unit", "ms"))
    if v in (None, ""):
        print(
            "WARNING: caliper_getvehicle_latency.value is empty in config/cited_constants.yaml "
            "— 'with ledger (estimate)' columns left out"
        )
        return None, ""
    if unit not in NS:
        raise SystemExit(f"cited_constants.yaml: unit {unit!r} not one of {list(NS)}")
    return float(v) * NS[unit], str(d.get("citation", ""))


# --- T1 setup ------------------------------------------------------------------------------------


def t1_setup(runs: list[load.Run]) -> tuple[Table, dict[str, Any]] | None:
    if not runs:
        return None
    roles = [r for r in ("pi", "laptop") if any(x.role == r for x in runs)]
    pick = {
        role: max((x for x in runs if x.role == role), key=lambda x: x.stamp)
        for role in roles
    }
    link = "—"
    # Prefer the vehicle host's runs: they carry the real link. Mac-only runs
    # (wire_sizes, store_scale) are loopback by construction and must not win.
    link = "—"
    for r in [x for x in runs if x.role == "pi"] + [x for x in runs if x.role != "pi"]:
        p = r.meta.get("params", {})
        hit = next((p[k] for k in ("rsu_a", "rsu") if isinstance(p.get(k), str)), None)
        if hit is not None:
            link = "loopback (127.0.0.1)" if "127.0.0.1" in hit else f"Wi-Fi to {hit}"
            break

    def lib(h: dict[str, Any], k: str) -> str:
        return str(h.get("libraries", {}).get(k, "—"))

    fields: list[tuple[str, Any]] = [
        ("Role", lambda h: {"pi": "OBU (vehicle)", "laptop": "RSU-A / RSU-B"}),
        ("Board / model", lambda h: h.get("board_model", "—")),
        ("CPU", lambda h: h.get("cpu_model", "—")),
        (
            "Cores (phys./log.)",
            lambda h: f"{h.get('cores_physical')}/{h.get('cores_logical')}",
        ),
        (
            "RAM (GiB)",
            lambda h: (
                sig4(h["ram_bytes"] / 2**30)
                if isinstance(h.get("ram_bytes"), int)
                else "—"
            ),
        ),
        ("OS", lambda h: h.get("os", "—")),
        ("Kernel", lambda h: h.get("kernel", "—")),
        ("Freq. governor", lambda h: h.get("freq_governor", "—")),
        ("Power source", lambda h: h.get("power_source", "—")),
        ("Python", lambda h: h.get("python", {}).get("version", "—")),
        ("pycryptodome", lambda h: lib(h, "pycryptodome")),
        ("gmpy2 (GMP)", lambda h: f"{lib(h, 'gmpy2')} ({lib(h, 'gmpy2_backend')})"),
        ("hashlib OpenSSL", lambda h: lib(h, "hashlib_openssl")),
        ("SQLite", lambda h: lib(h, "sqlite3")),
    ]
    rows = []
    for label, fn in fields:
        cells = []
        for role in roles:
            h = pick[role].meta.get("host", {})
            v = fn(h)
            cells.append(_tex_escape(str(v[role] if isinstance(v, dict) else v)))
        rows.append([label] + cells)
    rows.append(["Link"] + [link] * len(roles))
    hdr = ["Item"] + [{"pi": "Raspberry Pi", "laptop": "Laptop"}[r] for r in roles]
    if roles == ["laptop"]:
        hdr[-1] = "Laptop (Phase 1: OBU and RSUs)"
        rows[0][1] = "OBU and RSU-A / RSU-B"
    t = Table(
        "T1_setup",
        "Testbed setup (from meta.json of the input runs).",
        hdr,
        rows,
        "l" + "l" * len(roles),
        list(pick.values()),
    )
    return t, {role: pick[role].meta.get("host", {}).get("hostname") for role in roles}


# --- T2 primitives -------------------------------------------------------------------------------

PRIM_LABEL = {
    "Th": "$T_h$ SHA-256",
    "Th_pycryptodome": "SHA-256 (pycryptodome, x-check)",
    "Th_cryptography": "SHA-256 (cryptography, x-check)",
    "Tecm_fixed": r"$T_{ecm}$ $k\cdot G$",
    "Tecm_var": r"$T_{ecm}$ $k\cdot P$",
    "Teca": "$T_{eca}$ $P+Q$",
    "Tmm": "$T_{mm}$",
    "Tmadd": "$T_{madd}$",
    "Tpd": "$T_{pd}$ point decode",
    "Tconv": "affine conversion (impl.)",
    "Tinf": "infinity check (impl.)",
    "Trng": "$T_{rng}$",
    "Tlookup": "$T_{lookup}$",
    "T_sig_ra": "RA sig. verify",
    "T_timer": "timer overhead",
    "Tbp": "$T_{bp}$ pairing (cmp.)",
    "Tex": "$T_{ex}$ mod. exp. (cmp.)",
    "Tmi": "$T_{mi}$ mod. inverse (cmp.)",
    "Taes_enc": "AES-256-GCM enc (cmp.)",
    "Taes_dec": "AES-256-GCM dec (cmp.)",
    "Tecies_enc": "ECIES-P256 enc (cmp.)",
    "Tecies_dec": "ECIES-P256 dec (cmp.)",
    "C_login": "OBU login",
    "C_vehicle_step1": "Vehicle Step-1",
    "C_rsu_step2": "RSU Step-2",
    "C_rsu_step3": "RSU Step-3",
    "C_rsu_step4": "RSU Step-4",
    "C_rsu_steps2_4": "RSU Steps 2--4",
    "C_vehicle_step5": "Vehicle Step-5",
}


def t2_primitives(runs: list[load.Run]) -> tuple[Table, dict[str, Any]] | None:
    sel = {}
    for role in ("pi", "laptop"):
        s = [r for r in runs if r.role == role]
        if s:
            sel[role] = max(s, key=lambda r: r.stamp)
    if not sel:
        return None
    data = {role: load.read_primitives(r) for role, r in sel.items()}
    keys: list[tuple[str, str]] = []
    for df in data.values():
        for k in zip(df["primitive"], df["param"].astype(str)):
            if k not in keys:
                keys.append(k)
    blob: dict[str, Any] = {}
    rows, sections = [], {}
    for i, (prim, param) in enumerate(keys):
        if prim.startswith("C_") and not any(k[0].startswith("C_") for k in keys[:i]):
            sections[len(rows)] = "Composite protocol steps (no network)"
        if i == 0:
            sections[0] = "Primitives"
        label = PRIM_LABEL.get(prim, _tex_escape(prim))
        if param:
            label += f" ({_tex_escape(param)})"
        row = [label]
        for role in ("pi", "laptop"):
            df = data.get(role)
            if df is None:
                row += ["—", "—", "—"]
                continue
            m = df[(df["primitive"] == prim) & (df["param"].astype(str) == param)]
            s = summarize(m["ns"].to_numpy(), m["run"].to_numpy())
            blob[f"{role}|{prim}|{param}"] = _clean(s)
            row += [sig4(s["median"] / 1e3), pm(s, 1e3), sig4(s["p95"] / 1e3)]
        rows.append(row)
    hdr = [
        "Operation",
        r"Pi median ($\mu$s)",
        r"Pi mean $\pm$ sd ($\mu$s)",
        r"Pi p95 ($\mu$s)",
        r"Laptop median ($\mu$s)",
        r"Laptop mean $\pm$ sd ($\mu$s)",
        r"Laptop p95 ($\mu$s)",
    ]
    n_note = "; ".join(
        f"{role}: {r.meta.get('params', {}).get('runs')} runs $\\times$ "
        f"{r.meta.get('params', {}).get('iterations_per_run')} iterations"
        for role, r in sel.items()
    )
    t = Table(
        "T2_primitives",
        "Primitive and composite-step execution times (one call per iteration).",
        hdr,
        rows,
        "l" + "r" * 6,
        list(sel.values()),
        [
            f"{n_note}; timer overhead is reported, never subtracted",
            "'—': host not measured yet",
        ],
        sections,
    )
    return t, blob


# --- T3 handshake --------------------------------------------------------------------------------

T3_ROWS = [
    ("Vehicle", "t_login", "OBU login (not in total)"),
    ("Vehicle", "t_step1", "Step-1 (MSG1)"),
    ("Vehicle", "t_encode", "encode MSG1"),
    ("Vehicle", "t_rtt", "MSG1 sent $\\to$ MSG2 received"),
    ("Vehicle", "t_decode", "decode MSG2"),
    ("Vehicle", "t_step5", "Step-5 (verify, SK$'$)"),
    ("Vehicle", "t_total", "\\textbf{Total} (Step-1 $\\to$ SK$'$)"),
    ("RSU", "rsu_t_decode", "decode MSG1"),
    ("RSU", "rsu_t_step2", "Step-2 (incl. lookup)"),
    ("RSU", "rsu_t_lookup", "credential lookup (local store)"),
    ("RSU", "rsu_t_step3", "Step-3"),
    ("RSU", "rsu_t_step4", "Step-4 (MSG2, SK)"),
    ("RSU", "rsu_t_encode", "encode MSG2"),
]


def t3_handshake(
    run: load.Run, ledger_ns: float | None, cite: str
) -> tuple[Table, dict] | None:
    """E2 per-step breakdown; one column group per D14 condition (warm = gap 0, cold = gap > 0)."""
    hs, ping = load.read_handshake(run)
    if hs.empty:
        return None
    gaps = sorted(hs["gap_ms"].unique())
    est_col = ledger_ns is not None
    blob: dict[str, Any] = {load.gap_label(g): {} for g in gaps}
    rows, sections = [], {}
    last = None
    for side, col, label in T3_ROWS:
        if side != last:
            sections[len(rows)] = f"{side} (own clock)"
            last = side
        row = [label]
        for g in gaps:
            h = hs[hs["gap_ms"] == g]
            s = summarize(h[col].to_numpy(), h["run"].to_numpy())
            blob[load.gap_label(g)][col] = _clean(s)
            row += [sig4(s["median"] / 1e3), pm(s, 1e3), sig4(s["p95"] / 1e3)]
            if est_col:
                if col == "t_total":
                    est = h["t_total"] - h["rsu_t_lookup"] + ledger_ns
                    es = summarize(est.to_numpy(), h["run"].to_numpy())
                    blob[load.gap_label(g)]["t_total_with_ledger_estimate"] = _clean(es)
                    row.append(sig4(es["median"] / 1e3))
                else:
                    row.append("—")
        rows.append(row)
    if not ping.empty and "t_connect_echo" in ping:
        s = summarize(ping["t_connect_echo"].to_numpy())
        blob["ping_t_connect_echo"] = _clean(s)
        sections[len(rows)] = "Network reference (measured once, before the runs)"
        width = 4 if est_col else 3
        rows.append(
            [
                "TCP connect + 1-byte echo (ping)",
                sig4(s["median"] / 1e3),
                pm(s, 1e3),
                sig4(s["p95"] / 1e3),
            ]
            + (["—"] if est_col else [])
            + ["—"] * width * (len(gaps) - 1)
        )
    hdr = ["Step"]
    for g in gaps:
        lab = load.gap_label(g).capitalize()
        hdr += [
            rf"{lab}: median ($\mu$s)",
            rf"{lab}: mean $\pm$ sd ($\mu$s)",
            rf"{lab}: p95 ($\mu$s)",
        ]
        if est_col:
            hdr.append(rf"{lab}: with ledger, est. median ($\mu$s)")
    n_txt = "; ".join(
        f"{load.gap_label(g)}: n = {int((hs['gap_ms'] == g).sum())} handshakes, "
        f"{hs.loc[hs['gap_ms'] == g, 'run'].nunique()} runs"
        for g in gaps
    )
    notes = [
        "warm = back-to-back handshakes; cold = untimed idle gap before every handshake. "
        + load.D14_RATIONALE,
        n_txt + "; 95\\% CI of the mean and run-to-run CV in the stats JSON",
        "each duration on one machine's clock; vehicle and RSU rows joined on M\\_D[:8]",
        (
            "Phase 1: vehicle and RSUs on one host over loopback"
            if run.role == "laptop"
            else "vehicle on the Pi, RSU on the laptop, Wi-Fi"
        ),
    ]
    if est_col:
        notes.append(
            "\\textbf{estimate}: per handshake, total $-$ local lookup $+$ cited ledger "
            f"latency ({_tex_escape(cite)})"
        )
    t = Table(
        f"T3_handshake_{run.role}",
        "Failover handshake breakdown (E2), warm and cold conditions.",
        hdr,
        rows,
        "l" + "r" * (len(hdr) - 1),
        [run],
        notes,
        sections,
    )
    return t, blob


# --- T4 failover ---------------------------------------------------------------------------------


def t4_failover(
    run: load.Run, ledger_ns: float | None, cite: str, e2: load.Run | None
) -> tuple[Table, dict] | None:
    """E3 per (D14 condition, detect_on_close, hb_interval, hb_miss)."""
    df = load.read_failover(run)
    if df.empty:
        return None
    has_rsu = (
        "rsu_t_lookup" in df
        and pd.to_numeric(df["rsu_t_lookup"], errors="coerce").notna().any()
    )
    lookup_med = None
    if ledger_ns is not None and not has_rsu and e2 is not None:
        hs, _ = load.read_handshake(e2)
        if not hs.empty:
            lookup_med = float(np.median(hs["rsu_t_lookup"]))
    est_col = ledger_ns is not None and (has_rsu or lookup_med is not None)
    if ledger_ns is not None and not est_col:
        print(
            "WARNING: T4 ledger estimate needs RSU-B rows or an E2 run — column left out"
        )
    split = [
        "t_connect_b",
        "t_step1_b",
        "t_encode_b",
        "t_rtt_b",
        "t_decode_b",
        "t_step5_b",
        "rsu_t_decode",
        "rsu_t_step2",
        "rsu_t_lookup",
        "rsu_t_step3",
        "rsu_t_step4",
    ]
    bg = load.read_bgload(run)
    blob: dict[str, Any] = {"rsu_b_load": {}}
    for rate in sorted(df["rsu_b_background_rate"].unique()):
        d = bg.get(float(rate), {})
        blob["rsu_b_load"][load.rate_label(rate)] = {
            "label": load.achieved_label(rate, bg),  # raises if a loaded block has no summary
            "offered_per_s": float(rate),
            "achieved_per_s": d.get("achieved_rate", 0.0 if rate == 0 else None),
            "background_handshakes": d.get("handshakes", 0),
            "background_failed": d.get("handshakes", 0) - d.get("ok", 0),
        }
    rows = []
    keys = [
        "rsu_b_background_rate",
        "detect_on_close",
        "hb_interval_ms",
        "hb_miss_count",
    ]
    for (rate, doc, hb, miss), g in df.groupby(keys, sort=True):
        ld = blob["rsu_b_load"][load.rate_label(rate)]
        ok = g[g["success"]]
        sd = summarize(ok["t_detect"].to_numpy())
        st = summarize(ok["t_total"].to_numpy())
        sh = summarize(ok["t_handshake_b"].to_numpy())
        k = f"{load.rate_label(rate)}|doc={doc}|hb={hb}|miss={miss}"
        blob[k] = {
            "n": len(g),
            "ok": len(ok),
            "t_detect": _clean(sd),
            "t_total": _clean(st),
            "t_handshake_b": _clean(sh),
            "rsu_b_handshake_split_median_ns": {
                c: float(pd.to_numeric(ok[c], errors="coerce").median())
                for c in split
                if c in ok and pd.to_numeric(ok[c], errors="coerce").notna().any()
            },
            "errors": g.loc[~g["success"], "error"].value_counts().to_dict(),
        }
        row = [
            ld["label"].removeprefix("RSU-B load "),
            (
                f"{ld['background_failed']}/{ld['background_handshakes']}"
                if ld["background_handshakes"]
                else "—"
            ),
            "yes" if doc else "no",
            str(hb),
            str(miss),
            f"{len(ok)}/{len(g)}",
            sig4(sd["median"] / 1e6),
            sig4(sd["p95"] / 1e6),
            sig4(st["median"] / 1e6),
            sig4(st["p95"] / 1e6),
            sig4(sh["median"] / 1e6),
        ]
        if est_col:
            lk = (
                pd.to_numeric(ok["rsu_t_lookup"], errors="coerce").to_numpy()
                if has_rsu
                else lookup_med
            )
            est = ok["t_total"].to_numpy() - lk + ledger_ns
            es = summarize(est)
            blob[k]["t_total_with_ledger_estimate"] = _clean(es)
            row.append(sig4(es["median"] / 1e6))
        rows.append(row)
    hdr = [
        "RSU-B load, achieved (offered)",
        "BG failed/total",
        "Close detect",
        "HB int. (ms)",
        "HB miss",
        "OK/trials",
        "$t_{detect}$ median (ms)",
        "$t_{detect}$ p95 (ms)",
        "$t_{total}$ median (ms)",
        "$t_{total}$ p95 (ms)",
        "$t_{hs,B}$ median (ms)",
    ] + (["With ledger, est. $t_{total}$ median (ms)"] if est_col else [])
    notes = [
        "RSU-B load = background failover authentications per second against RSU-B from other "
        "registered vehicles (Poisson, separate process), labelled by the ACHIEVED rate "
        "(handshakes started / block duration, vehicle-host clock) with the offered rate in "
        "parentheses (D14); 0/s = no other traffic; BG failed/total = failed / all background "
        "handshakes of the block. Conditions are named by the measured load, not warm/cold "
        "(D14)",
        "$t_{detect}$: CTRL\\_KILL sent $\\to$ RSU-A declared failed (vehicle clock, D6); "
        "$t_{total}$: kill $\\to$ SK$'$ with RSU-B; $t_{hs,B}$: Step-1 $\\to$ SK$'$ with RSU-B "
        "(per-step split and RSU-B's own step times in the stats JSON)",
        "close detect = no: silent failure (main scenario); yes: closed TCP connection "
        "also counts (best case)",
        "heartbeat, CTRL\\_KILL and the static beacon list are testbed additions",
    ] + _conn_note(run)
    if run.role == "pi" and any(r > 0 for r in bg):
        notes.append(
            "the background load generator runs on the same Pi (CPU pinned at 600 MHz, D19) as "
            "the measured vehicle, so it could not reach the offered rate and competes with the "
            "measured vehicle for CPU"
        )
    used = [run]
    if est_col:
        if has_rsu:
            notes.append(
                "\\textbf{estimate}: per trial, $t_{total}$ $-$ RSU-B's local lookup $+$ cited "
                f"ledger latency ({_tex_escape(cite)})"
            )
        elif e2 is not None:
            used.append(e2)
            notes.append(
                "\\textbf{estimate}: $t_{total}$ $-$ median local lookup from E2 "
                f"({sig4(lookup_med / 1e3)} $\\mu$s) $+$ cited ledger latency "
                f"({_tex_escape(cite)})"
            )
    t = Table(
        f"T4_failover_{run.role}",
        "End-to-end failover (E3) by RSU-B background load.",
        hdr,
        rows,
        "lrccc" + "r" * (len(hdr) - 5),
        used,
        notes,
    )
    return t, blob


# --- T5 scalability ------------------------------------------------------------------------------


PHASE1_SHARED = "Phase 1: load generator and RSU share one host"


def _phase_note(run: load.Run) -> list[str]:
    return [PHASE1_SHARED] if run.role == "laptop" else []


def _conn_note(run: load.Run) -> list[str]:
    """D15: how the background / load traffic used TCP connections (from the run's meta.json)."""
    c = run.meta.get("params", {}).get("connections")
    if not isinstance(c, dict):
        return ["every handshake on a fresh TCP connection (run made before D15)"]
    n = c.get("load_handshakes_per_connection")
    return [
        f"background/load traffic on persistent TCP connections ({n} handshakes per connection, "
        "D15); every measured handshake on a fresh connection"
    ]


def t5a_storm(run: load.Run) -> tuple[Table, dict] | None:
    d = load.read_storm(run)
    tr, ve, rt = d["storm_trials"], d["storm_vehicles"], d["storm_rsu_trials"]
    if tr.empty:
        return None
    blob: dict[str, Any] = {}
    rows = []
    for n, g in tr.groupby("n"):
        v = ve[(ve["n"] == n) & (ve["outcome"] == "ok")]
        s_last = summarize(g.loc[g["all_ok"] == 1, "time_to_last_sk"].to_numpy())
        s_v = summarize(v["t_conn_lat"].to_numpy(), v["trial"].to_numpy())
        cpu = (
            rt.loc[rt["n"] == n, "cpu_cores"]
            if not rt.empty
            else pd.Series(dtype=float)
        )
        s_cpu = summarize(cpu.to_numpy())
        blob[str(n)] = {
            "trials": len(g),
            "failed": int(g["failed"].sum()),
            "vehicles": int(g["vehicles"].sum()),
            "time_to_last_sk": _clean(s_last),
            "vehicle_t_conn_lat": _clean(s_v),
            "rsu_b_cpu_cores": _clean(s_cpu),
        }
        rows.append(
            [
                str(n),
                str(len(g)),
                f"{int(g['failed'].sum())}/{int(g['vehicles'].sum())}",
                sig4(s_last["median"] / 1e6),
                sig4(s_last["p95"] / 1e6),
                sig4(s_v["median"] / 1e6),
                sig4(s_v["p95"] / 1e6),
                sig4(s_cpu["median"]),
            ]
        )
    hdr = [
        "$N$",
        "Trials",
        "Failed/total",
        "Last SK$'$ median (ms)",
        "Last SK$'$ p95 (ms)",
        "Per-vehicle median (ms)",
        "Per-vehicle p95 (ms)",
        "RSU-B CPU (cores)",
    ]
    notes = [
        "time to last SK$'$: common release $t_0$ $\\to$ last vehicle's SK$'$ (trials where all "
        "succeeded); per-vehicle: connect start $\\to$ SK$'$; stale MSG1 counts as failure (D7)"
    ]
    t = Table(
        "T5a_storm",
        "Failover storm (E4a): $N$ vehicles fail over to RSU-B at once.",
        hdr,
        rows,
        "r" * len(hdr),
        [run],
        notes + _phase_note(run),
    )
    return t, blob


def t5b_store_scale(run: load.Run) -> tuple[Table, dict] | None:
    df = load.read_store_scale(run)
    if df.empty:
        return None
    blob: dict[str, Any] = {}
    rows = []
    for (backend, size), g in df.groupby(["backend", "size"]):

        def st(name: str, g: pd.DataFrame = g) -> dict[str, float]:
            m = g[g["primitive"] == name]
            return summarize(m["ns"].to_numpy(), m["run"].to_numpy())

        lr, lq, rs = st("T_lookup_real"), st("T_lookup_rand"), st("T_rsu_steps234")
        cj = run.path / f"{backend}_{size}" / "cell.json"
        cell = json.loads(cj.read_text()) if cj.exists() else {}
        mem = cell.get("memory_bytes") if backend == "dict" else cell.get("file_bytes")
        blob[f"{backend}|{size}"] = {
            "lookup_real": _clean(lr),
            "lookup_rand": _clean(lq),
            "rsu_steps234": _clean(rs),
            "memory_or_file_bytes": mem,
        }
        rows.append(
            [
                backend,
                f"{size:,}".replace(",", "\\,"),
                sig4(lr["median"] / 1e3),
                sig4(lq["median"] / 1e3),
                sig4(lq["p95"] / 1e3),
                sig4(rs["median"] / 1e3),
                sig4(mem / 2**20) if isinstance(mem, (int, float)) else "—",
            ]
        )
    hdr = [
        "Backend",
        "Entries",
        r"Lookup real, median ($\mu$s)",
        r"Lookup rand., median ($\mu$s)",
        r"Lookup rand., p95 ($\mu$s)",
        r"RSU Steps 2--4, median ($\mu$s)",
        "Memory / file (MiB)",
    ]
    notes = [
        "fillers are SYNTHETIC: random ID, valid random $PU_V$, empty $\\sigma_V$ (D12); the "
        "measured vehicle is a real registered one",
        "dict: peak-RSS growth over generation + build; sqlite: database file size",
    ]
    t = Table(
        "T5b_store_scale",
        "Credential-store size vs. lookup and RSU latency (E4b).",
        hdr,
        rows,
        "lr" + "r" * 5,
        [run],
        notes,
    )
    return t, blob


def t5c_throughput(run: load.Run) -> tuple[Table, dict] | None:
    df = load.read_throughput(run)
    if df.empty:
        return None
    blob: dict[str, Any] = {}
    rows = []
    for w, g in df.groupby("workers"):
        s = summarize(g["auth_per_s"].to_numpy(), g["run"].to_numpy())
        p95 = float(np.median(g["p95_t_lat_ns"]))
        cpu = float(g["cpu_cores"].mean())
        sat = "yes" if bool(g["saturated"].astype(int).all()) else "no"
        blob[str(w)] = {
            "auth_per_s": _clean(s),
            "p95_t_lat_ns_median": p95,
            "cpu_cores_mean": cpu,
            "saturated_all": sat == "yes",
            "failed_in_window": int(g["failed_in_window"].sum()),
        }
        rows.append(
            [
                str(w),
                str(len(g)),
                sig4(s["median"]),
                pm(s, 1.0),
                sig4(p95 / 1e6),
                sig4(cpu),
                str(int(g["failed_in_window"].sum())),
                sat,
            ]
        )
    p = run.meta.get("params", {})
    hdr = [
        "Workers",
        "Runs",
        "Auth/s median",
        r"Auth/s mean $\pm$ sd",
        "Latency p95 (ms)",
        "RSU CPU (cores)",
        "Failed",
        "Saturated",
    ]
    notes = [
        f"measured window {p.get('duration_s')} s after {p.get('warmup_s')} s warm-up; "
        f"{p.get('concurrency_per_worker')} clients per worker; latency p95 = median over runs; "
        "saturated = every worker $\\geq$ 0.90 CPU (unsaturated points are kept)"
    ] + _conn_note(run)
    t = Table(
        "T5c_throughput",
        "RSU throughput vs. worker processes (E4c).",
        hdr,
        rows,
        "r" * 7 + "c",
        [run],
        notes + _phase_note(run),
    )
    return t, blob


def t5d_load_latency(run: load.Run, e2: load.Run | None) -> tuple[Table, dict] | None:
    """E4d: probe latency and RSU step times vs offered open-loop background load (D14)."""
    summ, pr = load.read_load_latency(run)
    if summ.empty:
        return None
    steps = ["rsu_t_step2", "rsu_t_step3", "rsu_t_step4"]
    ref: dict[str, float] = {}
    if e2 is not None:
        hs, _ = load.read_handshake(e2)
        warm = hs[hs["gap_ms"] == 0] if not hs.empty else hs
        if not warm.empty:
            ref = {c: float(np.median(warm[c])) for c in steps}
    blob: dict[str, Any] = {"e2_warm_reference_ns": ref or None}
    rows = []
    for _, r in summ.sort_values("offered_rate").iterrows():
        rate = float(r["offered_rate"])
        ok = pr[(pr["offered_rate"] == rate) & (pr["ok"] == 1)] if not pr.empty else pr
        st = summarize(ok["t_total"].to_numpy()) if not ok.empty else summarize([])
        med = (
            {
                c: float(pd.to_numeric(ok[c], errors="coerce").median())
                for c in ["rsu_t_decode", *steps]
            }
            if not ok.empty
            else {}
        )
        dev = max(abs(med[c] / ref[c] - 1) for c in steps) if ref and med else None
        fails = int(r["probe_failed"]) + int(r["bg_failed_in_window"])
        blob[f"{rate:g}"] = {
            "achieved_rate": float(r["achieved_rate"]),
            "probe_n": int(r["probe_n"]),
            "probe_ok": int(r["probe_ok"]),
            "failures_probe": int(r["probe_failed"]),
            "failures_background_in_window": int(r["bg_failed_in_window"]),
            "probe_t_total": _clean(st),
            "rsu_step_medians_ns": med,
            "rsu_cpu_cores": (
                None if pd.isna(r["rsu_cpu_cores"]) else float(r["rsu_cpu_cores"])
            ),
            "max_step_deviation_vs_e2_warm": dev,
        }
        rows.append(
            [
                f"{rate:g}",
                sig4(float(r["achieved_rate"])),
                f"{int(r['probe_ok'])}/{int(r['probe_n'])}",
                str(fails),
                sig4(st["median"] / 1e3),
                sig4(st["p95"] / 1e3),
                *(sig4(med[c] / 1e3) if med else "—" for c in ["rsu_t_decode", *steps]),
                "—" if pd.isna(r["rsu_cpu_cores"]) else sig4(float(r["rsu_cpu_cores"])),
                "—" if dev is None else f"{100 * dev:.1f}",
            ]
        )
    p = run.meta.get("params", {})
    hdr = [
        "Offered (auth/s)",
        "Achieved (auth/s)",
        "Probe OK/n",
        "Failures",
        r"Probe $t_{total}$ median ($\mu$s)",
        r"Probe $t_{total}$ p95 ($\mu$s)",
        r"RSU decode median ($\mu$s)",
        r"RSU Step-2 median ($\mu$s)",
        r"RSU Step-3 median ($\mu$s)",
        r"RSU Step-4 median ($\mu$s)",
        "RSU CPU (cores)",
        r"Max Step-2/3/4 dev. vs E2 warm (\%)",
    ]
    ref_txt = (
        f"(E2 warm reference from {_tex_escape(e2.rel)})"
        if ref and e2 is not None
        else "(no E2 warm run on this host: not computed)"
    )
    notes = [
        "open-loop Poisson background failover authentications on one RSU (separate processes, "
        "other registered vehicles); a probe vehicle runs one handshake every "
        f"{p.get('probe_interval_ms')} ms for {p.get('duration_s')} s after "
        f"{p.get('warmup_s')} s of background warm-up; achieved = background handshakes started "
        "in the probe window / window length; failures = probe + background failures in the window",
        "step times and the probe total are the probe's own handshakes; RSU CPU = "
        "$\\Delta$process time / $\\Delta$wall time over the RSU rows in the window",
        "last column: largest |median / E2-warm median $-$ 1| over RSU Steps 2--4 "
        + ref_txt
        + "; D14 sets E3's warm rate to the lowest rate within 10\\% (after Phase 2)",
    ] + _conn_note(run)
    used = [run] + ([e2] if ref and e2 is not None else [])
    t = Table(
        "T5d_load_latency",
        "RSU latency vs. offered background load (E4d).",
        hdr,
        rows,
        "r" * len(hdr),
        used,
        notes + _phase_note(run),
    )
    return t, blob


# --- main ----------------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> list[Path]:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    load.add_common_args(ap)
    args = ap.parse_args(argv)
    out = Path(args.out)
    runs = load.discover(Path(args.raw))
    ledger_ns, cite = cited_ledger_ns()

    def sel(exp: str, role: str | None = None) -> list[load.Run]:
        return load.select(runs, exp, role, args.run)

    used_all: set[str] = set()
    written: list[Path] = []

    def emit(res: tuple[Table, dict] | None) -> None:
        if res is None:
            return
        t, blob = res
        used_all.update(r.rel for r in t.used)
        written.extend(write(t, out, blob))

    prim, hs, fo = sel("primitives"), sel("handshake"), sel("failover")
    storm, scale, tp = sel("storm"), sel("store_scale"), sel("throughput")
    ll = sel("load_latency")
    all_used = prim + hs + fo + storm + scale + tp + ll + sel("wire_sizes")
    load.print_warnings(all_used)
    emit(t1_setup(all_used))
    emit(t2_primitives(prim))
    for r in hs:
        emit(t3_handshake(r, ledger_ns, cite))
    for r in fo:
        e2 = next((h for h in hs if h.host == r.host), None)
        emit(t4_failover(r, ledger_ns, cite, e2))

    def newest(xs: list[load.Run]) -> load.Run | None:
        return max(xs, key=lambda r: r.stamp) if xs else None

    for fn, lst in ((t5a_storm, storm), (t5b_store_scale, scale), (t5c_throughput, tp)):
        r = newest(lst)
        if r is not None:
            emit(fn(r))
    r_ll = newest(ll)
    if r_ll is not None:
        emit(t5d_load_latency(r_ll, next((h for h in hs if h.host == r_ll.host), None)))
    for exp, lst in (
        ("primitives", prim),
        ("handshake", hs),
        ("failover", fo),
        ("storm", storm),
        ("store_scale", scale),
        ("throughput", tp),
        ("load_latency", ll),
    ):
        if not lst:
            print(f"NOTE: no kept {exp} run — its table is not generated")
    print("\nwrote:")
    for p in written:
        print(f"  {p.relative_to(load.REPO) if p.is_relative_to(load.REPO) else p}")
    return written


if __name__ == "__main__":
    if not main():
        raise SystemExit("ERROR: no table was generated (no kept run under --raw)")
