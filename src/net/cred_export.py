"""Export ONLY the vehicle credentials the Pi needs into one file for the USB stick (Mac side).

Phase 2 (DECISIONS.md D16): the RA setup (``net.ra_setup``) runs on the Mac. The Pi (vehicle host)
receives, in one JSON file:
- the first K registered vehicles, by index (vehicle 0 = the measured / probe vehicle), each
  with its login inputs ID_V and PIN (D4: entered at login; kept only to automate the testbed)
  and its OBU state ⟨PID_V, M_V, N_V, O_V⟩ + PU_V, σ_V (TESTBED ASSUMPTION D4);
- the PUBLIC static beacon list ⟨RSU id, PU_R⟩ (authenticity of PU_R is a testbed assumption).
It never contains an RSU private key, RSU registration state, PR_RA or the credential store:
those stay on the Mac. ``check_no_rsu_secrets`` enforces this on export and on import.

K (default): the largest number of vehicles any vehicle-host experiment uses with this config:
  max(storm.n_vehicles) (E4a), 1 + 20 (E3 background, bench/failover.py bg_vehicles limit),
  1 + background processes at the highest E4d rate; E4c reuses the exported vehicles round-robin.

The file carries a SHA-256 over its payload (integrity on the stick) and the beacon fingerprint,
which ``bench/rsu_agent.py`` compares with the Mac's state at every split run (stale credentials
after a new RA setup are refused).

Usage (Mac):  python -m net.cred_export --out /Volumes/USB/bfail_vehicle_creds.json [--k K]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bfail.config import DEFAULT_STATE_DIR, Config, load_config

from .state import BEACON_FILE, load_keys, obu_from_json

FORMAT = "bfail-vehicle-credentials/1"
E3_BG_LIMIT = 20  # bench/failover.py bg_vehicles(limit=20)
E4D_PER_PROCESS_RATE = 200.0  # bench/load_latency.py PER_PROCESS_RATE
FORBIDDEN_KEYS = {"rsus", "pr_r", "pr_ra", "pid_r", "c_r", "sigma_r", "pu_ra"}


def beacon_fingerprint(state_dir: str | Path) -> str:
    """SHA-256 over the static beacon list's ⟨RSU key, id, PU_R⟩ (public); "" if missing."""
    p = Path(state_dir) / BEACON_FILE
    if not p.exists():
        return ""
    rsus = json.loads(p.read_text())["rsus"]
    canon = {k: [v["id"], v["pu_r"]] for k, v in sorted(rsus.items())}
    return hashlib.sha256(json.dumps(canon, sort_keys=True).encode()).hexdigest()


def payload_sha256(payload: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def check_no_rsu_secrets(obj: Any, path: str = "") -> None:
    """Raise ValueError if any RSU / RA key material appears anywhere in ``obj``."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in FORBIDDEN_KEYS and not (path == "/beacon" and k == "rsus"):
                raise ValueError(f"RSU/RA material {path}/{k} must never leave the RSU host")
            check_no_rsu_secrets(v, f"{path}/{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            check_no_rsu_secrets(v, f"{path}[{i}]")


def vehicles_needed(cfg: Config) -> dict[str, int]:
    rates = cfg.load_latency_rates
    v = cfg.load_latency.get("load_processes", "auto")
    procs = (
        max((math.ceil(r / E4D_PER_PROCESS_RATE) for r in rates if r > 0), default=0)
        if v in (None, "auto")
        else int(v)
    )
    return {
        "E4a storm": max(cfg.storm_n),
        "E3 background": 1 + E3_BG_LIMIT,
        "E4d background": 1 + procs,
        "E2/E5 measured": 1,
    }


def export(state_dir: str | Path, k: int) -> dict[str, Any]:
    keys = load_keys(state_dir)
    vehicles = keys["vehicles"]
    if not 1 <= k <= len(vehicles):
        raise SystemExit(f"--k {k}: state has {len(vehicles)} vehicles (python -m net.ra_setup)")
    beacon = json.loads((Path(state_dir) / BEACON_FILE).read_text())
    sel = [
        {"index": i, "id_v": v["id_v"], "pin": v["pin"], "obu": dict(v["obu"])}
        for i, v in enumerate(vehicles[:k])
    ]
    for v in sel:
        obu_from_json(v["obu"])  # validates every point before it goes on the stick
    payload = {
        "format": FORMAT,
        "note": (
            "Vehicle-side credentials only (Phase 2 vehicle host). ID_V/PIN are login inputs kept "
            "to automate the testbed; OBU also stores PU_V and sigma_V (TESTBED ASSUMPTION D4). "
            "No RSU private key, RSU state, PR_RA or credential store is included."
        ),
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_host": socket.gethostname(),
        "rts": keys.get("rts"),
        "registered_total": len(vehicles),
        "vehicles": sel,
        "beacon": {"note": beacon.get("note", ""), "rsus": beacon["rsus"]},
        "beacon_fingerprint": beacon_fingerprint(state_dir),
    }
    check_no_rsu_secrets(payload)
    return {"payload": payload, "sha256": payload_sha256(payload)}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--out", required=True, help="file on the USB stick")
    ap.add_argument("--state", default=str(DEFAULT_STATE_DIR))
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument("--k", type=int, default=None, help="vehicles to export (default: see doc)")
    args = ap.parse_args(argv)
    need = vehicles_needed(load_config(args.config))
    k = args.k if args.k is not None else max(need.values())
    doc = export(args.state, k)
    out = Path(args.out)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(doc, f, indent=1)
    print(f"exported vehicles 0..{k - 1} ({k} of {doc['payload']['registered_total']}) -> {out}")
    print(f"  needed per experiment: {need}")
    print(f"  beacon fingerprint {doc['payload']['beacon_fingerprint'][:16]}  sha256 "
          f"{doc['sha256'][:16]}")  # fmt: skip
    print("  no RSU private keys, RSU state, PR_RA or credential store in the file (checked).")


if __name__ == "__main__":
    main()
