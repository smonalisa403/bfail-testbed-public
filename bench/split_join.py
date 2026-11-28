"""Join a Phase 2 vehicle-host run with its RSU-host run — on the Mac, after the USB transfer (D16).

A split run leaves two folders with the same run id:
  vehicle host (Pi): results/raw/<pi-host>/<exp>/<RUN_ID>/        (copied from the USB stick)
  RSU host (Mac):    results/raw/<mac-host>/<exp>_rsu/<RUN_ID>/     (written by bench/rsu_agent.py)
This script finds the RSU-host folder for the given vehicle-host folder and runs that experiment's
own join (rows are matched on hs_id = M_D[:8]; RSU durations use the RSU host's clock only; RSU CPU
windows come from the agent's marks on the RSU host's clock). The joined files are written into the
vehicle-host folder, which is what analysis/ reads; the join statistics go into its meta.json.
Raw files are never edited: joins only add new files (handshake_run*.csv, failover_joined.csv,
storm_joined.csv / storm_rsu_trials.csv, throughput_summary.csv, probe.csv /
load_latency_summary.csv).

Usage (Mac):  python bench/split_join.py results/raw/<pi-host>/<exp>/<RUN_ID> [--rsu-root DIR]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
for p in (str(SRC), str(REPO / "bench")):
    if p not in sys.path:
        sys.path.insert(0, p)


def find_rsu_dir(vehicle_dir: Path, root: Path) -> Path:
    exp, run_id = vehicle_dir.parent.name, vehicle_dir.name
    hits = sorted(p for p in root.glob(f"*/{exp}_rsu/{run_id}") if p.is_dir())
    if len(hits) != 1:
        raise SystemExit(
            f"expected exactly one RSU-host folder */{exp}_rsu/{run_id} under {root}, found "
            f"{[str(h) for h in hits]}"
        )
    return hits[0]


def join(vehicle_dir: Path, rsu_dir: Path) -> dict[str, Any]:
    exp = vehicle_dir.parent.name
    meta = json.loads((rsu_dir / "meta.json").read_text())
    if meta.get("aborted"):
        print(f"WARNING: the RSU-host run {rsu_dir} was ABORTED (control connection lost)")
    if exp == "handshake":
        import handshake

        stats = handshake.join(vehicle_dir, rsu_dir / "rsu_A.csv")
        handshake.summary(vehicle_dir)
    elif exp == "failover":
        import failover

        stats = failover.join(vehicle_dir, rsu_dir / "rsu_B.csv")
    elif exp == "storm":
        import storm

        stats = storm.join(vehicle_dir, rsu_dir)
        storm.summary(vehicle_dir)
    elif exp == "throughput":
        import throughput

        stats = throughput.join(vehicle_dir, rsu_dir)
    elif exp == "load_latency":
        import load_latency

        stats = load_latency.join(vehicle_dir, rsu_dir)
    else:
        raise SystemExit(f"no split join for experiment {exp!r}")
    mp = vehicle_dir / "meta.json"
    vm = json.loads(mp.read_text())
    vm.setdefault("join", {})
    vm["join"]["rsu_host_dir"] = str(rsu_dir)
    vm["join"]["rsu_host_meta"] = {
        "host": meta.get("host", {}).get("hostname"),
        "valid": meta.get("valid"),
        "aborted": meta.get("aborted"),
        "clock": {k: meta.get("clock", {}).get(k) for k in ("synchronized", "offset_ms", "reason")},
    }
    mp.write_text(json.dumps(vm, indent=1, default=str))
    return stats


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("vehicle_dir", help="results/raw/<pi-host>/<exp>/<RUN_ID>")
    ap.add_argument("--rsu-root", default=str(REPO / "results" / "raw"))
    ap.add_argument("--rsu-dir", default=None, help="explicit RSU-host folder (else searched)")
    args = ap.parse_args(argv)
    vd = Path(args.vehicle_dir).resolve()
    rd = Path(args.rsu_dir).resolve() if args.rsu_dir else find_rsu_dir(vd, Path(args.rsu_root))
    print(f"vehicle host: {vd}\nRSU host:     {rd}")
    print(f"join: {json.dumps(join(vd, rd), default=str)}")


if __name__ == "__main__":
    main()
