"""Run every experiment in sequence: E1, E2, E3, E4a, E4b, E4c, E6 (docs/METHODOLOGY.md).

Each experiment is its own bench script, started as a subprocess with ``--out`` set to a fresh
``results/raw/<host>/<experiment>/<UTC>/`` folder. This script does NOT change any measurement
logic; it only chooses counts and records the profile:
- ``profile.json`` in every experiment folder (``profile``, command, UTC start/end, exit code);
- ``results/raw/<host>/run_all/<UTC>/manifest.json`` listing all folders of this invocation.

Profiles:
  quick  small counts for dry runs (analysis marks every output built from them DRY RUN)
  full   no overrides: every count comes from config/testbed.yaml (the paper profile)

Precondition: ``state/`` holds the RA setup with enough vehicles for the storm
(``python -m net.ra_setup --k N``). If ``state/`` is missing it is created; an existing ``state/``
with too few vehicles is an error (never overwritten).

The full-profile runtime estimate (from config/testbed.yaml and per-unit costs calibrated on the
Phase 1 laptop's quick dry runs; rough) is printed before every full run and by ``--estimate``.

Phase 2 (D16), on the Pi (vehicle host), with bench/rsu_agent.py running on the Mac:
  python bench/run_all.py --profile full --split --only E2      # one experiment at a time
``--split`` runs E2, E3, E4a, E4c, E4d in their ``split`` mode, E1 locally, E5
(bench/energy_phases.py) only when named in ``--only``; E4b and E6 are RSU-host (Mac) experiments
and are refused. It never runs the RA setup: state/ must hold the imported vehicle credentials.

Usage:  python bench/run_all.py --profile quick|full [--only E1 E3] [--config PATH] [--split]
        python bench/run_all.py --estimate            # print the full-profile estimate only
"""

from __future__ import annotations

import argparse
import json
import math
import os
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import _harness  # noqa: E402
import sysinfo  # noqa: E402

from bfail.config import DEFAULT_STATE_DIR, load_config  # noqa: E402

# (key, experiment folder name, script, fixed extra args)
EXPERIMENTS: list[tuple[str, str, str, list[str]]] = [
    ("E1", "primitives", "primitives.py", ["-q"]),
    ("E2", "handshake", "handshake.py", ["local"]),
    ("E3", "failover", "failover.py", ["local", "-q"]),
    ("E4a", "storm", "storm.py", ["local", "-q"]),
    ("E4b", "store_scale", "store_scale.py", []),
    ("E4c", "throughput", "throughput.py", []),
    ("E4d", "load_latency", "load_latency.py", []),
    ("E6", "wire_sizes", "wire_sizes.py", []),
]

SPLIT_MODE = {"E2", "E3", "E4a", "E4c", "E4d"}  # D16: run with mode "split" on the vehicle host
MAC_ONLY = {"E4b", "E6"}  # RSU-host experiments (need the credential store / RSU keys)
E5 = ("E5", "energy", "energy_phases.py", [])  # only with --split --only E5 (needs the meter)
# E1b comparison primitives (Option B subset): only when named in --only, so a default run is
# unchanged. Runs locally on each host, like E1.
E1B = ("E1b", "primitives_cmp", "primitives_cmp.py", ["-q"])

QUICK: dict[str, list[str]] = {
    "E1": ["--warmup", "10", "-n", "50", "--runs", "2"],
    "E1b": ["--warmup", "10", "-n", "50", "--runs", "2"],
    "E2": ["--warmup", "10", "-n", "50", "--runs", "2", "--pings", "10"],
    "E3": ["--trials", "3"],
    "E4a": ["--n", "1", "10", "--trials", "2"],
    "E4b": ["--sizes", "1000", "10000", "--runs", "1", "-n", "100", "--warmup", "10"],
    "E4c": ["--workers", "1", "2", "--runs", "1", "--warmup-s", "1", "--duration-s", "3"],
    "E4d": ["--rates", "0", "50", "200", "--warmup-s", "1", "--duration-s", "4"],
    "E6": ["-k", "5"],
    "E5": ["--rehearsal"],
}


def _vehicles_needed(cfg_data: dict[str, Any], profile: str) -> int:
    if profile == "quick":
        return max(int(x) for x in QUICK["E4a"][1 : QUICK["E4a"].index("--trials")])
    return max(int(x) for x in cfg_data.get("storm", {}).get("n_vehicles", [1]))


def ensure_state(state: Path, need: int) -> None:
    keys = state / "keys.json"
    if not keys.exists():
        print(f"state/ missing: running RA setup with {need} vehicles", flush=True)
        subprocess.run(
            [sys.executable, "-m", "net.ra_setup", "--k", str(need), "--state", str(state)],
            check=True,
            env=_harness.child_env(),
            cwd=REPO,
        )
        return
    have = len(json.loads(keys.read_text()).get("vehicles", []))
    if have < need:
        raise SystemExit(
            f"state/ has {have} registered vehicles, the storm needs {need}. Regenerate on purpose "
            f"with: python -m net.ra_setup --k {need} --force   (not done automatically)"
        )


# --- full-profile runtime estimate ---------------------------------------------------------------
# Per-unit wall-clock costs (seconds), calibrated on the Phase 1 laptop (Apple M2, loopback) from
# quick dry runs during development. Rough: the Pi (Phase 2) and Wi-Fi will differ. Waits that
# the config fixes (gaps, kill delays, heartbeat detection, restart delays, durations) are
# computed exactly.
C_E1_ITER = 9e-3  # one iteration of every E1 bench (primitives + composites + chain building)
C_E2_WARM = 4e-3  # one back-to-back handshake incl. login, connect and close
C_E2_COLD = 6e-3  # one cold handshake on top of its gap
C_E2_PING = 2e-3
C_PROC = 2.0  # starting RSU / helper processes
C_STORM_TRIAL = 2.0  # one storm trial, plus C_STORM_VEH per vehicle
C_STORM_VEH = 0.02
C_SCALE_ENTRY = 35e-6  # generating + inserting one synthetic store entry
C_SCALE_ITER = 0.8e-3  # one E4b iteration (lookups + RSU steps 2-4)
C_SCALE_CELL = 0.6
C_TP_POINT = 1.5  # per throughput point on top of warm-up + duration
C_LL_RATE = 1.5  # per E4d rate on top of warm-up + duration


def estimate_full(cfg: Any) -> list[tuple[str, str, float]]:
    """(key, what, seconds) per experiment for --profile full."""
    d = cfg.data
    b = d.get("bench", {})
    warm, n, runs = int(b.get("warmup", 100)), int(b.get("iterations", 1000)), int(b.get("runs", 5))
    out: list[tuple[str, str, float]] = []
    out.append(("E1", f"{runs} runs x {warm + n} iterations", runs * (warm + n) * C_E1_ITER))

    gaps, cold_total = cfg.handshake_gaps_ms, cfg.handshake_cold_total
    e2 = 100 * C_E2_PING + warm * C_E2_WARM + C_PROC
    parts = []
    for g in gaps:
        if g == 0:
            e2 += runs * n * C_E2_WARM
            parts.append(f"warm {runs * n}")
        else:
            k = runs * min(n, math.ceil(cold_total / runs))
            e2 += k * (g / 1000 + C_E2_COLD)
            parts.append(f"cold({g} ms) {k}")
    out.append(("E2", "handshakes: " + ", ".join(parts), e2))

    lo, hi = cfg.kill_delay_ms
    kill = (lo + hi) / 2000
    restart = cfg.restart_delay_ms / 1000
    rates = cfg.rsu_b_background_rates
    e3, trials = C_PROC, 0
    for rate in rates:
        if rate > 0:
            e3 += cfg.rsu_b_background_warmup_ms / 1000
        for doc in cfg.detect_on_close:
            for i in cfg.hb_intervals_ms:
                for m in cfg.hb_miss_counts:
                    t = cfg.failover_trials(doc)
                    detect = 0.005 if doc else i * m / 1000
                    e3 += t * (kill + detect + restart)
                    trials += t
    out.append(("E3", f"{trials} trials ({len(rates)} RSU-B loads {rates})", e3))

    sn, st = cfg.storm_n, cfg.storm_trials
    out.append(
        (
            "E4a",
            f"N={sn} x {st} trials",
            3.0 + st * sum(C_STORM_TRIAL + C_STORM_VEH * x for x in sn),
        )
    )
    sizes, backs = cfg.store_scale_sizes, cfg.store_scale_backends
    e4b = len(backs) * sum(
        x * C_SCALE_ENTRY + runs * (n + warm) * C_SCALE_ITER + C_SCALE_CELL for x in sizes
    )
    out.append(("E4b", f"{len(backs)} backends x sizes {sizes}", e4b))
    tp = cfg.throughput
    ws = cfg.throughput_workers(os.cpu_count() or 1)
    tr = int(tp.get("runs", 5))
    pt = float(tp.get("warmup_s", 5)) + float(tp.get("duration_s", 30)) + C_TP_POINT
    out.append(("E4c", f"workers {ws} x {tr} runs", len(ws) * tr * pt))
    ll = cfg.load_latency
    lr = cfg.load_latency_rates
    per = float(ll.get("warmup_s", 3)) + float(ll.get("duration_s", 30)) + C_LL_RATE
    out.append(("E4d", f"{len(lr)} rates {lr}", len(lr) * per))
    out.append(("E6", "wire sizes", 1.0))
    return out


def print_estimate(cfg: Any) -> None:
    rows = estimate_full(cfg)
    total = sum(r[2] for r in rows)
    print("Full-profile runtime estimate (rough; per-unit costs calibrated on the Phase 1 laptop):")
    for key, what, sec in rows:
        print(f"  {key:4s} {sec / 60:7.1f} min   {what}")
    print(f"  {'total':4s} {total / 60:7.1f} min  (= {total / 3600:.1f} h)", flush=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--profile", choices=["quick", "full"])
    ap.add_argument("--estimate", action="store_true", help="print the full-profile estimate only")
    ap.add_argument(
        "--only", nargs="+", default=None, choices=[e[0] for e in EXPERIMENTS] + ["E1b", "E5"]
    )
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument("--state", default=str(DEFAULT_STATE_DIR))
    ap.add_argument(
        "--split",
        action="store_true",
        help="Phase 2 vehicle host: split modes via the RSU host's agent (D16)",
    )
    args = ap.parse_args(argv)

    cfg = load_config(args.config)
    if args.estimate:
        print_estimate(cfg)
        return 0
    if args.profile is None:
        ap.error("--profile quick|full is required (or --estimate)")
    if args.profile == "full":
        print_estimate(cfg)
    if args.split:
        bad = sorted(set(args.only or []) & MAC_ONLY)
        if bad:
            ap.error(f"{bad} run on the RSU host (Mac), not with --split")
        keys = Path(args.state) / "keys.json"
        if not keys.exists():
            ap.error(f"{keys} missing: import the vehicle credentials (python -m net.cred_import)")
        need = _vehicles_needed(cfg.data, args.profile)
        have = len(json.loads(keys.read_text()).get("vehicles", []))
        if have < need and (args.only is None or "E4a" in args.only):
            ap.error(f"{have} vehicles imported, E4a needs {need} (re-export with --k {need})")
    else:
        if args.only and "E5" in args.only:
            ap.error("E5 runs on the Pi with --split")
        ensure_state(Path(args.state), _vehicles_needed(cfg.data, args.profile))

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    manifest_dir = _harness.results_root() / socket.gethostname() / "run_all" / ts
    manifest: dict[str, Any] = {
        "profile": args.profile,
        "split": args.split,
        "utc_start": sysinfo.utc_now(),
        "config_path": str(cfg.path),
        "config_sha256": cfg.sha256,
        "git": {k: v for k, v in sysinfo.git_info().items() if k != "dirty_files"},
        "experiments": [],
    }
    pool = EXPERIMENTS + [E1B] + ([E5] if args.split else [])
    selected = [e for e in pool if args.only is None or e[0] in args.only]
    if args.only is None:
        selected = [e for e in selected if e[0] != "E1b"]
    if args.split:
        selected = [e for e in selected if e[0] not in MAC_ONLY]
        if args.only is None:
            selected = [e for e in selected if e[0] != "E5"]
    rc = 0
    for key, exp, script, fixed in selected:
        out = _harness.out_dir(exp)
        if args.split and key in SPLIT_MODE:
            fixed = ["split"] + [a for a in fixed if a != "local"]
        cmd = [
            sys.executable,
            str(REPO / "bench" / script),
            *fixed,
            "--config",
            str(cfg.path),
            "--out",
            str(out),
        ]
        if script != "primitives.py":  # primitives.py builds its own in-memory world
            cmd += ["--state", args.state]
        if args.profile == "quick":
            cmd += QUICK[key]
        prof: dict[str, Any] = {
            "profile": args.profile,
            "experiment": key,
            "command": cmd,
            "split": bool(args.split and key in SPLIT_MODE | {"E5"}),
            "utc_start": sysinfo.utc_now(),
        }
        (out / "profile.json").write_text(json.dumps(prof, indent=1))
        print(f"\n=== {key} {exp} ({args.profile}) -> {out}", flush=True)
        t0 = time.monotonic()
        rc = subprocess.run(cmd, env=_harness.child_env(), cwd=REPO).returncode
        prof.update(
            utc_end=sysinfo.utc_now(), seconds=round(time.monotonic() - t0, 1), exit_code=rc
        )
        (out / "profile.json").write_text(json.dumps(prof, indent=1))
        manifest["experiments"].append(
            {
                "key": key,
                "experiment": exp,
                "dir": str(out),
                "exit_code": rc,
                "seconds": prof["seconds"],
            }
        )
        if rc != 0:
            print(f"!!! {key} exited with code {rc}; stopping", flush=True)
            break
    manifest["utc_end"] = sysinfo.utc_now()
    manifest_dir.mkdir(parents=True, exist_ok=True)
    (manifest_dir / "manifest.json").write_text(json.dumps(manifest, indent=1))
    print(f"\nmanifest: {manifest_dir / 'manifest.json'}")
    for e in manifest["experiments"]:
        print(f"  {e['key']:4s} exit {e['exit_code']}  {e['seconds']:8.1f} s  {e['dir']}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
