"""Backup-RSU discovery: ⟨RSU id, PU_R⟩ (docs/PROTOCOL_SPEC.md, "Failover testbed additions").

Modes (config ``beacon.mode``):
- ``static`` — read ⟨RSU id, PU_R⟩ from ``state/beacon.json`` written by ``net.ra_setup``.
- ``udp``    — UDP beacon advertisement; not implemented yet.

TESTBED ASSUMPTION: the authenticity of PU_R obtained here is assumed (stated in the paper).
The vehicle uses this PU_R in Step-1 and checks MSG2's PU_R against it in Step-5 (DECISIONS.md D3).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from Crypto.PublicKey.ECC import EccPoint

from bfail.config import Config
from bfail.encoding import EncPoint, enc_point, id_from_name

from .state import BEACON_FILE, pt_from_hex


@dataclass(frozen=True)
class BeaconEntry:
    name: str
    id_r: bytes
    pu_r: EccPoint
    # D13: encodings of PU_R computed once where the key enters the vehicle (beacon / static list)
    pu_r_enc: EncPoint = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "pu_r_enc", enc_point(self.pu_r))


def get_rsu(cfg: Config, rsu: str, state_dir: str | Path) -> BeaconEntry:
    """Return ⟨RSU id, PU_R⟩ of RSU "A" or "B" according to ``beacon.mode``."""
    mode = cfg.beacon_mode
    if mode == "static":
        return _static(rsu, state_dir)
    if mode == "udp":
        raise NotImplementedError("UDP beacon mode is not implemented yet; use beacon.mode: static")
    raise ValueError(f"unknown beacon mode {mode!r} (static | udp)")


def _static(rsu: str, state_dir: str | Path) -> BeaconEntry:
    p = Path(state_dir) / BEACON_FILE
    if not p.exists():
        raise FileNotFoundError(f"{p} not found (run: python -m net.ra_setup)")
    entry = json.loads(p.read_text())["rsus"][rsu.upper()]
    return BeaconEntry(
        name=entry["id"], id_r=id_from_name(entry["id"]), pu_r=pt_from_hex(entry["pu_r"])
    )
