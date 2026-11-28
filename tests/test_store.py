"""Credential stores (TESTBED: local store replaces the blockchain lookup) and config."""

from __future__ import annotations

import hashlib
import random
from pathlib import Path

import pytest

from bfail import ec, params, protocol
from bfail.config import EXAMPLE_CONFIG, load_config
from bfail.encoding import point_to_wire, ser
from bfail.entities import VehicleRecord
from bfail.errors import InvalidPoint
from bfail.store import DictStore, SqliteStore, TimedStore, open_store, pu_from_store


@pytest.fixture(scope="module")
def records() -> list[VehicleRecord]:
    rng = random.Random(7)
    ra = protocol.ra_init(rng.randrange(1, params.q))
    out = []
    for _ in range(5):
        _, rec = protocol.register_vehicle(
            ra, rng.randbytes(20), rng.randrange(1, params.q), "0000", rng.randbytes(32)
        )
        out.append(rec)
    return out


def _key(r: VehicleRecord) -> tuple[bytes, bytes, bytes]:
    return r.id_v, point_to_wire(r.pu_v), r.sigma_v


def test_dict_and_sqlite_agree(records: list[VehicleRecord], tmp_path: Path) -> None:
    d = DictStore()
    s = SqliteStore(tmp_path / "s.sqlite")
    d.preload(records)
    s.preload(records)
    assert len(d) == len(s) == len(records)
    for r in records:
        dr, sr = d.get(r.id_v), s.get(r.id_v)
        assert dr is not None and sr is not None
        assert _key(dr) == _key(sr) == _key(r)
    assert d.get(bytes(20)) is None and s.get(bytes(20)) is None
    s.close()


def test_open_store_from_file(records: list[VehicleRecord], tmp_path: Path) -> None:
    p = tmp_path / "store.sqlite"
    s = SqliteStore(p)
    s.preload(records)
    s.close()
    for kind in ("dict", "sqlite"):
        st = open_store(kind, p)
        assert len(st) == len(records)
        got = st.get(records[2].id_v)
        assert got is not None and _key(got) == _key(records[2])
        st.close()
    with pytest.raises(ValueError):
        open_store("ledger", p)
    with pytest.raises(FileNotFoundError):
        open_store("dict", tmp_path / "missing.sqlite")


def test_sqlite_stores_pu_v_uncompressed(records: list[VehicleRecord], tmp_path: Path) -> None:
    """D10: PU_V is stored as x || y (64 B) and read back with an on-curve check."""
    s = SqliteStore(tmp_path / "s.sqlite")
    s.preload(records)
    raw = s._conn.execute("SELECT pu_v FROM vehicles").fetchall()
    assert raw and all(len(r[0]) == params.SER_LEN for r in raw)
    s.close()
    good = ser(records[0].pu_v)
    assert ec.points_equal(pu_from_store(good), records[0].pu_v)


@pytest.mark.parametrize(
    "bad",
    [
        b"\x02" + bytes(32),  # old 33-byte compressed format
        bytes(64),  # (0, 0) is not on P-256
        params.p.to_bytes(32, "big") + bytes(32),  # x >= p
    ],
)
def test_pu_from_store_rejects(bad: bytes) -> None:
    with pytest.raises(InvalidPoint):
        pu_from_store(bad)


def test_pu_from_store_rejects_off_curve() -> None:
    p = ec.mul_fixed(12345)
    off = int(p.x).to_bytes(32, "big") + ((int(p.y) + 1) % params.p).to_bytes(32, "big")
    with pytest.raises(InvalidPoint):
        pu_from_store(off)


def test_timed_store_records_lookup(records: list[VehicleRecord]) -> None:
    d = DictStore()
    d.preload(records)
    t = TimedStore(d)
    assert t.get(records[0].id_v) is not None
    assert t.last_ns > 0


def test_config_sha256_and_defaults() -> None:
    cfg = load_config(EXAMPLE_CONFIG)
    assert cfg.sha256 == hashlib.sha256(EXAMPLE_CONFIG.read_bytes()).hexdigest()
    assert cfg.rsu("A").id == "RSU-A" and cfg.rsu("b").port == 9002
    assert cfg.delta_t == 2 and cfg.replay_cache is False and cfg.verify_record_sig is False
    with pytest.raises(FileNotFoundError):
        load_config(EXAMPLE_CONFIG.parent / "does-not-exist.yaml")
