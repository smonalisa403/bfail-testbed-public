"""E5 energy from a power-meter CSV + the Pi's markers.json (docs/METHODOLOGY.md, E5).

Inputs (raw, never edited):
  <run>/markers.json   written by bench/energy.py on the Pi (UTC phase start/end, ops)
  <run>/meter.csv      the meter's own CSV, copied unchanged into the run folder (or --meter PATH)
Column mapping: ``energy.meter_csv`` in config/testbed.yaml (or CLI overrides):
  timestamp         column name of the sample time
  timestamp_format  unix_s | unix_ms | iso | a strptime format such as "%Y-%m-%d %H:%M:%S.%f"
  timezone          zone of NAIVE timestamps: "UTC" (default) or a fixed offset "+01:00"
  clock_offset_s    added to every meter timestamp (logger clock correction; default 0, recorded)
  power             power column (W)  — or —  voltage + current columns (V, A)
  voltage_scale / current_scale / power_scale   unit factors (e.g. mA -> current_scale 0.001)
  delimiter, skip_rows
Method:
  P_idle   = mean power of the samples in [idle start + trim, idle end - trim]
  P_active = mean power of the samples in [phase start + trim, phase end - trim]
  energy per op = (P_active - P_idle) x phase duration / ops in phase     (trim = 1 s by default)
  radio_tx additionally: per transmitted byte = energy per frame / frame bytes.
  Also reported: P_active (total power), sample count and sample rate per window.
Never V x I nameplate ratings: only metered samples are used.

Outputs (results/summary/ by default): energy_<host>.json, energy_<host>.csv, T_energy_<host>.tex,
each with provenance (input paths and SHA-256 of the meter CSV). A REHEARSAL markers file, an
unknown meter model ("TBD") or windows below 10 Hz are flagged; rehearsal outputs say DRY RUN.

Usage:  python analysis/energy.py results/raw/<pi-host>/energy/<RUN> [--meter PATH] [--out DIR]
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bfail.config import load_config  # noqa: E402

MIN_RATE_HZ = 10.0


def _tz(spec: str) -> timezone:
    if spec.upper() in ("UTC", "Z", ""):
        return timezone.utc
    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", spec)
    if not m:
        raise ValueError(f"timezone must be UTC or +HH:MM, got {spec!r}")
    sign = 1 if m.group(1) == "+" else -1
    return timezone(sign * timedelta(hours=int(m.group(2)), minutes=int(m.group(3))))


def parse_ts(v: str, fmt: str, tz: timezone) -> float:
    """Meter timestamp -> Unix seconds (UTC)."""
    v = v.strip()
    if fmt == "unix_s":
        return float(v)
    if fmt == "unix_ms":
        return float(v) / 1000.0
    dt = datetime.fromisoformat(v.replace("Z", "+00:00")) if fmt == "iso" else datetime.strptime(
        v, fmt
    )  # fmt: skip
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=tz)
    return dt.timestamp()


def read_meter(path: Path, m: dict[str, Any]) -> list[tuple[float, float]]:
    """(unix time, power W) samples, sorted by time."""
    fmt = str(m.get("timestamp_format", "unix_s"))
    tz = _tz(str(m.get("timezone", "UTC")))
    off = float(m.get("clock_offset_s", 0.0))
    ts_col = m.get("timestamp")
    if not ts_col:
        raise SystemExit("energy.meter_csv.timestamp (column name) is not set")
    pw, vc, cc = m.get("power"), m.get("voltage"), m.get("current")
    if not pw and not (vc and cc):
        raise SystemExit("energy.meter_csv: set either power, or voltage and current")
    out: list[tuple[float, float]] = []
    with path.open(newline="", encoding="utf-8-sig") as f:
        for _ in range(int(m.get("skip_rows", 0))):
            next(f)
        for row in csv.DictReader(f, delimiter=str(m.get("delimiter", ","))):
            if not row.get(ts_col):
                continue
            t = parse_ts(row[ts_col], fmt, tz) + off
            if pw:
                p = float(row[pw]) * float(m.get("power_scale", 1.0))
            else:
                p = (float(row[vc]) * float(m.get("voltage_scale", 1.0))) * (
                    float(row[cc]) * float(m.get("current_scale", 1.0))
                )
            out.append((t, p))
    out.sort()
    return out


def window(samples: list[tuple[float, float]], a: float, b: float) -> dict[str, Any]:
    vals = [p for t, p in samples if a <= t <= b]
    n = len(vals)
    return {
        "n": n,
        "mean_w": sum(vals) / n if n else None,
        "rate_hz": n / (b - a) if b > a else None,
        "from_unix": a,
        "to_unix": b,
    }


def compute(markers: dict[str, Any], samples: list[tuple[float, float]]) -> dict[str, Any]:
    trim = float(markers.get("trim_s", 1.0))
    idle = markers["idle"]
    w_idle = window(samples, idle["start_unix"] + trim, idle["end_unix"] - trim)
    flags: list[str] = []
    if w_idle["mean_w"] is None:
        raise SystemExit("no meter samples inside the idle window: check timestamps / timezone")
    p_idle = w_idle["mean_w"]
    phases = []
    for ph in markers["phases"]:
        w = window(samples, ph["start_unix"] + trim, ph["end_unix"] - trim)
        if ph["duration_s"] <= 2 * trim:
            flags.append(f"{ph['name']}: phase {ph['duration_s']:.2f} s <= 2 x trim {trim:g} s")
        row: dict[str, Any] = {
            "phase": ph["name"],
            "param": ph.get("param", ""),
            "duration_s": ph["duration_s"],
            "ops": ph["ops"],
            "samples": w["n"],
            "rate_hz": w["rate_hz"],
            "p_active_w": w["mean_w"],
            "p_idle_w": p_idle,
            "p_incr_w": None,
            "energy_per_op_uj": None,
            "energy_per_byte_uj": None,
        }
        if w["mean_w"] is None or not ph["ops"]:
            flags.append(f"{ph['name']}: no samples or no ops")
        else:
            row["p_incr_w"] = w["mean_w"] - p_idle
            e_op = row["p_incr_w"] * ph["duration_s"] / ph["ops"]
            row["energy_per_op_uj"] = e_op * 1e6
            if ph.get("frame_bytes"):
                row["energy_per_byte_uj"] = e_op / ph["frame_bytes"] * 1e6
        if w["rate_hz"] is not None and w["rate_hz"] < MIN_RATE_HZ:
            flags.append(f"{ph['name']}: {w['rate_hz']:.1f} Hz < {MIN_RATE_HZ:g} Hz")
        phases.append(row)
    if w_idle["rate_hz"] is not None and w_idle["rate_hz"] < MIN_RATE_HZ:
        flags.append(f"idle: {w_idle['rate_hz']:.1f} Hz < {MIN_RATE_HZ:g} Hz")
    return {"idle": w_idle, "phases": phases, "flags": flags, "trim_s": trim}


def _sig4(x: float | None) -> str:
    return "—" if x is None else f"{x:.4g}"


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("run", help="results/raw/<pi-host>/energy/<RUN>")
    ap.add_argument("--meter", default=None, help="meter CSV (default <run>/meter.csv)")
    ap.add_argument("--config", default=None, help="column mapping: energy.meter_csv")
    ap.add_argument("--map", nargs="*", default=[], help="override mapping: key=value ...")
    ap.add_argument("--out", default=str(REPO / "results" / "summary"))
    args = ap.parse_args(argv)
    run = Path(args.run)
    markers = json.loads((run / "markers.json").read_text())
    meter = Path(args.meter) if args.meter else run / "meter.csv"
    if not meter.exists():
        raise SystemExit(f"{meter} missing: copy the meter's CSV there unchanged")
    mapping = dict(load_config(args.config).energy.get("meter_csv") or {})
    for kv in args.map:
        k, _, v = kv.partition("=")
        mapping[k] = v
    res = compute(markers, read_meter(meter, mapping))
    model = str(markers.get("meter_model", "TBD"))
    if model in ("", "TBD"):
        res["flags"].append("meter model not recorded (energy.meter_model = TBD)")
    dry = bool(markers.get("rehearsal"))
    host = str(markers.get("host", run.parent.parent.name))
    prov = {
        "generated_by": "analysis/energy.py — do not edit by hand",
        "dry_run": dry,
        "markers": str(run / "markers.json"),
        "meter_csv": str(meter),
        "meter_csv_sha256": hashlib.sha256(meter.read_bytes()).hexdigest(),
        "meter_model": model,
        "column_mapping": mapping,
        "method": "energy per op = (P_active - P_idle) x phase duration / ops; "
        f"{res['trim_s']:g} s trimmed at each window edge",
        "rsu_host": "not measured (mains-powered RSU)",
    }
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"energy_{host}.json").write_text(json.dumps({"provenance": prov, **res}, indent=1))
    with (out / f"energy_{host}.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(res["phases"][0]) if res["phases"] else ["phase"])
        w.writeheader()
        w.writerows(res["phases"])
    tex = [f"% {prov['generated_by']}", f"% meter CSV sha256 {prov['meter_csv_sha256']}"]
    if dry:
        tex.insert(0, "% DRY RUN (rehearsal markers) — not paper numbers")
    tex += [
        r"\begin{tabular}{lrrrr}",
        r"\hline",
        r"Phase & $P_{active}$ (W) & $P_{active}-P_{idle}$ (W) & Energy/op ($\mu$J) & "
        r"Energy/byte ($\mu$J) \\",
        r"\hline",
    ]
    for p in res["phases"]:
        tex.append(
            f"{p['phase'].replace('_', r'_')} & {_sig4(p['p_active_w'])} & {_sig4(p['p_incr_w'])}"
            f" & {_sig4(p['energy_per_op_uj'])} & {_sig4(p['energy_per_byte_uj'])} \\\\"
        )
    tex += [r"\hline", r"\end{tabular}",
            f"% P_idle = {_sig4(res['idle']['mean_w'])} W over {res['idle']['n']} samples; "
            "RSU host not measured (mains-powered RSU)"]  # fmt: skip
    (out / f"T_energy_{host}.tex").write_text("\n".join(tex) + "\n")
    print(("DRY RUN (rehearsal) — " if dry else "") + f"P_idle {_sig4(res['idle']['mean_w'])} W")
    for p in res["phases"]:
        print(f"  {p['phase']:16s} P_active {_sig4(p['p_active_w']):>8s} W  "
              f"E/op {_sig4(p['energy_per_op_uj']):>10s} µJ  ({p['samples']} samples)")  # fmt: skip
    for fl in res["flags"]:
        print(f"FLAG {fl}")
    print(f"wrote {out}/energy_{host}.json, .csv, T_energy_{host}.tex")


if __name__ == "__main__":
    main()
