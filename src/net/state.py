"""Read/write the git-ignored ``state/`` folder produced by ``net.ra_setup``.

Files:
- ``store.sqlite`` — credential store ⟨ID_V, PU_V, σ_V⟩ (TESTBED: replaces the blockchain lookup)
- ``keys.json``    — PU_RA, RSU long-term state, vehicle login inputs + OBU state
                     (secret; mode 0600)
- ``beacon.json``  — public ⟨RSU id, PU_R⟩ for the static beacon list

Points are stored as hex of the 33-byte SEC1-compressed encoding and re-validated on load.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from Crypto.PublicKey.ECC import EccPoint

from bfail import ec
from bfail.encoding import point_to_wire
from bfail.entities import OBUState, RSUState

STORE_FILE = "store.sqlite"
KEYS_FILE = "keys.json"
BEACON_FILE = "beacon.json"


def pt_hex(p: EccPoint) -> str:
    return point_to_wire(p).hex()


def pt_from_hex(s: str) -> EccPoint:
    return ec.decode_point(bytes.fromhex(s))


def rsu_to_json(r: RSUState) -> dict[str, Any]:
    return {
        "id_r": r.id_r.hex(),
        "pr_r": format(r.pr_r, "064x"),
        "pu_r": pt_hex(r.pu_r),
        "pid_r": r.pid_r.hex(),
        "c_r": r.c_r.hex(),
        "sigma_r": r.sigma_r.hex(),
    }


def rsu_from_json(d: dict[str, Any]) -> RSUState:
    return RSUState(
        id_r=bytes.fromhex(d["id_r"]),
        pr_r=int(d["pr_r"], 16),
        pu_r=pt_from_hex(d["pu_r"]),
        pid_r=bytes.fromhex(d["pid_r"]),
        c_r=bytes.fromhex(d["c_r"]),
        sigma_r=bytes.fromhex(d["sigma_r"]),
    )


def obu_to_json(o: OBUState) -> dict[str, Any]:
    return {
        "pid_v": o.pid_v.hex(),
        "m_v": o.m_v.hex(),
        "n_v": o.n_v.hex(),
        "o_v": o.o_v.hex(),
        "pu_v": pt_hex(o.pu_v),  # TESTBED ASSUMPTION (D4)
        "sigma_v": o.sigma_v.hex(),  # TESTBED ASSUMPTION (D4)
    }


def obu_from_json(d: dict[str, Any]) -> OBUState:
    return OBUState(
        pid_v=bytes.fromhex(d["pid_v"]),
        m_v=bytes.fromhex(d["m_v"]),
        n_v=bytes.fromhex(d["n_v"]),
        o_v=bytes.fromhex(d["o_v"]),
        pu_v=pt_from_hex(d["pu_v"]),
        sigma_v=bytes.fromhex(d["sigma_v"]),
    )


def load_keys(state_dir: str | Path) -> dict[str, Any]:
    p = Path(state_dir) / KEYS_FILE
    if not p.exists():
        raise FileNotFoundError(f"{p} not found (run: python -m net.ra_setup)")
    return json.loads(p.read_text())


def load_pu_ra(state_dir: str | Path) -> EccPoint:
    return pt_from_hex(load_keys(state_dir)["pu_ra"])


def load_rsu(state_dir: str | Path, rsu: str) -> RSUState:
    return rsu_from_json(load_keys(state_dir)["rsus"][rsu.upper()])


def load_vehicle(state_dir: str | Path, index: int) -> tuple[bytes, str, OBUState]:
    """Return (ID_V, PIN, OBU state) of vehicle ``index``.

    ID_V and PIN are login inputs (D4: entered at login); they are kept in keys.json only so
    the testbed can log in without a human.
    """
    vehicles = load_keys(state_dir)["vehicles"]
    if not 0 <= index < len(vehicles):
        raise IndexError(f"vehicle index {index} out of range (0..{len(vehicles) - 1})")
    return _vehicle(vehicles[index])


def load_vehicles(
    state_dir: str | Path, indices: list[int] | None = None
) -> dict[int, tuple[bytes, str, OBUState]]:
    """Like ``load_vehicle`` for many vehicles, reading keys.json once (E4: up to 500 vehicles)."""
    vehicles = load_keys(state_dir)["vehicles"]
    idx = list(range(len(vehicles))) if indices is None else list(indices)
    for i in idx:
        if not 0 <= i < len(vehicles):
            raise IndexError(f"vehicle index {i} out of range (0..{len(vehicles) - 1})")
    return {i: _vehicle(vehicles[i]) for i in idx}


def count_vehicles(state_dir: str | Path) -> int:
    """Number of registered vehicles in keys.json."""
    return len(load_keys(state_dir)["vehicles"])


def _vehicle(v: dict[str, Any]) -> tuple[bytes, str, OBUState]:
    return bytes.fromhex(v["id_v"]), str(v["pin"]), obu_from_json(v["obu"])
