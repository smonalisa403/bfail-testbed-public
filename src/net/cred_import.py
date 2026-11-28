"""Import the vehicle credentials from the USB stick into ``state/`` on the Pi (vehicle host).

Reads the file written by ``net.cred_export`` on the Mac, checks its format, its SHA-256, that it
contains no RSU / RA key material and that every OBU point decodes, then writes
- ``state/keys.json``  (mode 0600): ``vehicles`` only — NO ``rsus`` / ``pu_ra`` section, so any
  attempt to run an RSU on the Pi fails (RSU keys never leave the Mac);
- ``state/beacon.json``: the public static beacon list ⟨RSU id, PU_R⟩.
Refuses to overwrite an existing state/ unless ``--force``; refuses always if state/ holds RSU
material or a credential store (``store.sqlite``) — that would mean the Mac's state was copied.

Usage (Pi):  python -m net.cred_import /media/<user>/USB/bfail_vehicle_creds.json [--force]
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

from bfail.config import DEFAULT_STATE_DIR

from .cred_export import FORMAT, beacon_fingerprint, check_no_rsu_secrets, payload_sha256
from .state import BEACON_FILE, KEYS_FILE, STORE_FILE, obu_from_json


def load_export(path: str | Path) -> dict[str, Any]:
    doc = json.loads(Path(path).read_text())
    payload = doc.get("payload")
    if not isinstance(payload, dict) or payload.get("format") != FORMAT:
        raise SystemExit(f"{path}: not a {FORMAT} file")
    if payload_sha256(payload) != doc.get("sha256"):
        raise SystemExit(f"{path}: SHA-256 mismatch (file damaged or edited)")
    check_no_rsu_secrets(payload)
    idx = [v["index"] for v in payload["vehicles"]]
    if idx != list(range(len(idx))):
        raise SystemExit(f"{path}: vehicle indices must be 0..K-1 in order")
    for v in payload["vehicles"]:
        obu_from_json(v["obu"])
    return payload


def import_creds(path: str | Path, state_dir: str | Path, force: bool = False) -> dict[str, Any]:
    payload = load_export(path)
    st = Path(state_dir)
    keys_p, beacon_p = st / KEYS_FILE, st / BEACON_FILE
    if (st / STORE_FILE).exists():
        raise SystemExit(f"{st / STORE_FILE} exists: the RSU host's state must not be on the Pi")
    if keys_p.exists():
        old = json.loads(keys_p.read_text())
        if "rsus" in old or "pu_ra" in old:
            raise SystemExit(f"{keys_p} holds RSU/RA keys: remove the copied RSU-host state first")
        if not force:
            raise SystemExit(f"{keys_p} exists; use --force to replace it")
    st.mkdir(parents=True, exist_ok=True)
    keys = {
        "note": "Vehicle host state imported from the RSU host's export (no RSU keys). "
        "OBU also stores PU_V and sigma_V (TESTBED ASSUMPTION D4).",
        "rts": payload.get("rts"),
        "imported": {
            "file": str(Path(path).name),
            "created_utc": payload["created_utc"],
            "source_host": payload["source_host"],
            "beacon_fingerprint": payload["beacon_fingerprint"],
        },
        "vehicles": [
            {"id_v": v["id_v"], "pin": v["pin"], "obu": v["obu"]} for v in payload["vehicles"]
        ],
    }
    fd = os.open(keys_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(keys, f, indent=1)
    beacon_p.write_text(json.dumps(payload["beacon"], indent=1))
    if beacon_fingerprint(st) != payload["beacon_fingerprint"]:
        raise SystemExit("beacon fingerprint changed during import (bug)")
    return {"vehicles": len(keys["vehicles"]), "beacon_fingerprint": payload["beacon_fingerprint"]}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("file", help="bfail_vehicle_creds.json from the USB stick")
    ap.add_argument("--state", default=str(DEFAULT_STATE_DIR))
    ap.add_argument("--force", action="store_true", help="replace an existing vehicle state")
    args = ap.parse_args(argv)
    r = import_creds(args.file, args.state, args.force)
    print(f"imported {r['vehicles']} vehicles into {args.state}/keys.json (mode 0600) and "
          f"beacon.json; beacon fingerprint {r['beacon_fingerprint'][:16]}")  # fmt: skip
    print("no RSU keys on this host (checked). Delete the file from the USB stick when done.")


if __name__ == "__main__":
    main()
