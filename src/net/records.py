"""Per-handshake timing rows (raw ns values) and CSV output.

Raw values only; statistics are computed later in ``analysis/`` (docs/METHODOLOGY.md).
"""

from __future__ import annotations

import csv
from collections.abc import Sequence
from pathlib import Path
from typing import Any

HS_ID_BYTES = 8


def hs_id(m_d: bytes) -> str:
    """Handshake id for joining vehicle and RSU rows: hex of the first 8 bytes of M_D.

    M_D is already in MSG1 and differs per handshake (fresh R_J), so no protocol or wire change.
    """
    return bytes(m_d[:HS_ID_BYTES]).hex()


def write_csv(path: str | Path, rows: Sequence[dict[str, Any]]) -> None:
    """Write rows to CSV with the union of keys (first-seen order) as header."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fields: list[str] = []
    for r in rows:
        for k in r:
            if k not in fields:
                fields.append(k)
    with p.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
