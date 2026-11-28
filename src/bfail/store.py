"""Credential store: lookup ID_V -> ⟨ID_V, PU_V, σ_V⟩ (Sec. IV-B.2 Step-2, Sec. IV-D Step-2).

TESTBED: this LOCAL credential store replaces the Hyperledger Fabric (blockchain) GetVehicle lookup
of the paper. Every result that includes a lookup time must state this.

Backends:
- ``DictStore``   — in-memory dict (default for handshakes).
- ``SqliteStore`` — sqlite3 table (scale test E4b). PU_V is stored UNCOMPRESSED as x || y (64 bytes,
  ``encoding.ser``); on read the point is rebuilt with a range + on-curve check (DECISIONS.md D10:
  the local store minimises substitute-store overhead; the ledger cost is reported separately as
  the cited Caliper estimate). A store file in the old 33-byte compressed format is rejected with
  a message to regenerate it (``python -m net.ra_setup --force``).

The on-disk format written by ``net.ra_setup`` is always a sqlite file; ``open_store("dict", path)``
preloads it into a ``DictStore``.

``protocol.rsu_step2`` only calls ``store.get(id)``, so any object implementing ``get`` works.
"""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Protocol

from Crypto.PublicKey.ECC import EccPoint

from . import params
from .encoding import EncPoint, enc_id, ser
from .entities import VehicleRecord
from .errors import InvalidPoint


class CredentialStore(Protocol):
    """Interface of a credential store (TESTBED: replaces the blockchain lookup)."""

    def get(self, id_v: bytes) -> VehicleRecord | None: ...

    def preload(self, records: Iterable[VehicleRecord]) -> None: ...

    def records(self) -> Iterator[VehicleRecord]: ...

    def __len__(self) -> int: ...

    def close(self) -> None: ...


class DictStore:
    """In-memory credential store (TESTBED: replaces the blockchain lookup)."""

    kind = "dict"

    def __init__(self) -> None:
        self._d: dict[bytes, VehicleRecord] = {}

    def get(self, id_v: bytes) -> VehicleRecord | None:
        return self._d.get(id_v)

    def preload(self, records: Iterable[VehicleRecord]) -> None:
        for r in records:
            self._d[enc_id(r.id_v)] = r

    def records(self) -> Iterator[VehicleRecord]:
        return iter(list(self._d.values()))

    def __len__(self) -> int:
        return len(self._d)

    def close(self) -> None:
        pass


class SqliteStore:
    """sqlite3 credential store (TESTBED: replaces the blockchain lookup)."""

    kind = "sqlite"

    def __init__(self, path: str | Path = ":memory:") -> None:
        self.path = str(path)
        self._conn = sqlite3.connect(self.path)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS vehicles ("
            "id_v BLOB PRIMARY KEY, pu_v BLOB NOT NULL, sigma_v BLOB NOT NULL)"
        )
        self._conn.commit()

    def get(self, id_v: bytes) -> VehicleRecord | None:
        row = self._conn.execute(
            "SELECT id_v, pu_v, sigma_v FROM vehicles WHERE id_v = ?", (bytes(id_v),)
        ).fetchone()
        if row is None:
            return None
        return _row_to_record(row)

    def preload(self, records: Iterable[VehicleRecord]) -> None:
        rows = ((enc_id(r.id_v), ser(r.pu_v), bytes(r.sigma_v)) for r in records)
        with self._conn:
            self._conn.executemany(
                "INSERT OR REPLACE INTO vehicles (id_v, pu_v, sigma_v) VALUES (?, ?, ?)", rows
            )

    def records(self) -> Iterator[VehicleRecord]:
        rows = self._conn.execute("SELECT id_v, pu_v, sigma_v FROM vehicles").fetchall()
        return (_row_to_record(r) for r in rows)

    def __len__(self) -> int:
        return int(self._conn.execute("SELECT COUNT(*) FROM vehicles").fetchone()[0])

    def close(self) -> None:
        self._conn.close()


def pu_from_store(data: bytes) -> EccPoint:
    """Rebuild PU_V from its stored x || y (64 bytes) with a range and on-curve check (D10)."""
    if len(data) != params.SER_LEN:
        raise InvalidPoint(
            f"stored PU_V must be {params.SER_LEN} bytes (x || y, D10), got {len(data)}; "
            "regenerate the store with: python -m net.ra_setup --force"
        )
    x = int.from_bytes(data[: params.COORD_LEN], "big")
    y = int.from_bytes(data[params.COORD_LEN :], "big")
    p = params.p
    if x >= p or y >= p:
        raise InvalidPoint("stored PU_V coordinate >= p")
    if (y * y - (x * x * x + params.a * x + params.b)) % p != 0:
        raise InvalidPoint("stored PU_V is not on P-256")
    # (x, y) on the curve is never the point at infinity (b != 0, so (0, 0) is not on P-256).
    try:
        return EccPoint(x, y, params.CURVE_NAME)
    except ValueError as exc:  # library re-validates; should be unreachable after the check above
        raise InvalidPoint("stored PU_V rejected by pycryptodome") from exc


def _row_to_record(row: tuple[bytes, bytes, bytes]) -> VehicleRecord:
    data = bytes(row[1])
    pu_v = pu_from_store(data)
    # D13: the stored x || y (D10) IS ser(PU_V) (canonical 32-byte big-endian coordinates, checked
    # < p above), so the record's encodings come straight from the row, with no affine conversion.
    enc = EncPoint(point=pu_v, x=data[: params.COORD_LEN], y=data[params.COORD_LEN :], ser=data)
    return VehicleRecord(id_v=bytes(row[0]), pu_v=pu_v, sigma_v=row[2], pu_v_enc=enc)


class TimedStore:
    """Wraps a store; every ``get`` records its ``perf_counter_ns`` duration in ``last_ns``.

    Used by the RSU server to measure t_lookup separately without changing protocol.py.
    """

    def __init__(self, inner: CredentialStore) -> None:
        self.inner = inner
        self.last_ns = 0

    def get(self, id_v: bytes) -> VehicleRecord | None:
        t0 = time.perf_counter_ns()
        rec = self.inner.get(id_v)
        self.last_ns = time.perf_counter_ns() - t0
        return rec


def open_store(kind: str, sqlite_path: str | Path) -> DictStore | SqliteStore:
    """Open the RA-written sqlite file as ``kind``.

    "dict": preload all rows into memory; "sqlite": query the file directly.
    """
    if not Path(sqlite_path).exists():
        raise FileNotFoundError(f"credential store not found: {sqlite_path} (run net.ra_setup)")
    sq = SqliteStore(sqlite_path)
    if kind == "sqlite":
        return sq
    if kind == "dict":
        d = DictStore()
        d.preload(sq.records())
        sq.close()
        return d
    sq.close()
    raise ValueError(f"unknown store kind {kind!r} (dict | sqlite)")
