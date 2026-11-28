"""RA setup: register RSU-A, RSU-B and K vehicles; write credential store and keys to ``state/``.

Sec. IV-A (RA init), IV-B.1 (RSU registration), IV-B.2 (vehicle registration),
via ``bfail.protocol``.
All private keys and nonces come from a cryptographic RNG (``secrets``).
TESTBED: the credential store is a local sqlite file that replaces the blockchain.
PR_RA is never written to disk.

Usage:  python -m net.ra_setup [--k 10] [--state state] [--force]
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import time
from pathlib import Path

from bfail import params, protocol
from bfail.config import DEFAULT_STATE_DIR
from bfail.encoding import id_from_name
from bfail.store import SqliteStore

from .state import BEACON_FILE, KEYS_FILE, STORE_FILE, obu_to_json, pt_hex, rsu_to_json

RSU_NAMES = {"A": "RSU-A", "B": "RSU-B"}


def rand_scalar() -> int:
    """Uniform scalar in [1, q-1] from the OS CSPRNG."""
    return secrets.randbelow(params.q - 1) + 1


def rand_pin() -> str:
    return "".join(str(secrets.randbelow(10)) for _ in range(4))


def setup(
    state_dir: str | Path,
    k: int = 10,
    now: int | None = None,
    force: bool = False,
) -> dict[str, Path]:
    """Run RA init + registrations and write ``store.sqlite``, ``keys.json``, ``beacon.json``."""
    if k < 1:
        raise ValueError("k must be >= 1")
    out = Path(state_dir)
    paths = {
        name: out / f
        for name, f in (("store", STORE_FILE), ("keys", KEYS_FILE), ("beacon", BEACON_FILE))
    }
    if any(p.exists() for p in paths.values()):
        if not force:
            raise FileExistsError(f"{out} already holds state; use --force to overwrite")
        for p in paths.values():
            p.unlink(missing_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    rts = int(time.time()) if now is None else int(now)

    ra = protocol.ra_init(rand_scalar())

    rsus = {}
    for key, name in RSU_NAMES.items():
        rsu, _record = protocol.register_rsu(ra, id_from_name(name), rand_scalar(), rts)
        rsus[key] = rsu

    vehicles = []
    records = []
    ids: set[bytes] = set()
    while len(vehicles) < k:
        id_v = secrets.token_bytes(params.ID_LEN)
        if id_v in ids:
            continue
        ids.add(id_v)
        pin = rand_pin()
        obu, record = protocol.register_vehicle(
            ra, id_v, rand_scalar(), pin, secrets.token_bytes(params.R1_LEN)
        )
        records.append(record)
        vehicles.append({"id_v": id_v.hex(), "pin": pin, "obu": obu_to_json(obu)})

    store = SqliteStore(paths["store"])
    store.preload(records)
    store.close()

    keys = {
        "note": (
            "TESTBED state. Credential store = local sqlite (replaces the blockchain). "
            "OBU also stores PU_V and sigma_V (TESTBED ASSUMPTION D4). ID_V/PIN are login inputs, "
            "kept here only to automate the testbed."
        ),
        "rts": rts,
        "pu_ra": pt_hex(ra.pu_ra),
        "rsus": {key: {"name": RSU_NAMES[key], **rsu_to_json(r)} for key, r in rsus.items()},
        "vehicles": vehicles,
    }
    fd = os.open(paths["keys"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(keys, f, indent=1)

    beacon = {
        "note": "Static beacon list. Authenticity of PU_R is a TESTBED ASSUMPTION.",
        "rsus": {key: {"id": RSU_NAMES[key], "pu_r": pt_hex(r.pu_r)} for key, r in rsus.items()},
    }
    paths["beacon"].write_text(json.dumps(beacon, indent=1))
    return paths


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--k", type=int, default=10, help="number of vehicles (default 10)")
    ap.add_argument("--state", default=str(DEFAULT_STATE_DIR), help="output folder (git-ignored)")
    ap.add_argument("--force", action="store_true", help="overwrite existing state")
    args = ap.parse_args(argv)
    paths = setup(args.state, k=args.k, force=args.force)
    print(f"Registered RSU-A, RSU-B and {args.k} vehicles.")
    for name, p in paths.items():
        print(f"  {name:6s} -> {p}")
    print("TESTBED: local credential store replaces the blockchain lookup.")


if __name__ == "__main__":
    main()
