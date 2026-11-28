"""Params, encodings, H / H_q, EC helpers and the op counter.

Cross-checks use independent implementations where possible: hashlib for SHA-256 and the
`cryptography` package (OpenSSL) for P-256 scalar multiplication and SEC1 encodings.
"""

from __future__ import annotations

import hashlib
import random

import pytest
from Crypto.PublicKey import ECC
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec as cec

from bfail import ec, encoding, hashing, instrument, params
from bfail.errors import EncodingError, HashToZero, InvalidPoint
from bfail.instrument import OpCounts, counting

RNG = random.Random(20261120)
N_RANDOM = 200


def rand_scalar() -> int:
    return RNG.randrange(1, params.q)


def openssl_point(k: int, fmt: serialization.PublicFormat) -> bytes:
    priv = cec.derive_private_key(k, cec.SECP256R1())
    return priv.public_key().public_bytes(serialization.Encoding.X962, fmt)


# --- params ---------------------------------------------------------------------------------


def test_params_match_pycryptodome_curve() -> None:
    curve = ECC._curves["p256"]  # private attribute, used only as a test cross-check
    assert int(curve.p) == params.p
    assert int(curve.b) == params.b
    assert int(curve.order) == params.q
    assert (int(curve.Gx), int(curve.Gy)) == (params.Gx, params.Gy)


def test_generator_on_curve_and_order() -> None:
    assert (params.Gy**2 - (params.Gx**3 + params.a * params.Gx + params.b)) % params.p == 0
    assert (ec.G * params.q).is_point_at_infinity()
    assert not (ec.G * (params.q - 1)).is_point_at_infinity()


# --- scalars --------------------------------------------------------------------------------


def test_scalar_roundtrip_and_layout() -> None:
    assert encoding.enc_scalar(1) == b"\x00" * 31 + b"\x01"
    assert encoding.enc_scalar(params.q - 1) == (params.q - 1).to_bytes(32, "big")
    for _ in range(N_RANDOM):
        k = rand_scalar()
        b = encoding.enc_scalar(k)
        assert len(b) == params.SCALAR_LEN
        assert encoding.dec_scalar(b) == k


@pytest.mark.parametrize("bad", [0, -1, params.q, params.q + 1, 1 << 256])
def test_scalar_out_of_range_rejected(bad: int) -> None:
    with pytest.raises(EncodingError):
        encoding.enc_scalar(bad)


def test_dec_scalar_length_checked_but_not_range() -> None:
    assert encoding.dec_scalar(b"\xff" * 32) == (1 << 256) - 1  # >= q: caller's responsibility
    with pytest.raises(EncodingError):
        encoding.dec_scalar(b"\x01" * 31)


# --- IDs, PIN, timestamps -------------------------------------------------------------------


def test_id_from_name_zero_padded_ascii() -> None:
    assert encoding.id_from_name("RSU-A") == b"RSU-A" + b"\x00" * 15
    assert len(encoding.id_from_name("X" * 20)) == params.ID_LEN


@pytest.mark.parametrize("bad", ["", "X" * 21, "RSU-Ä"])
def test_id_from_name_rejects(bad: str) -> None:
    with pytest.raises(EncodingError):
        encoding.id_from_name(bad)


def test_enc_id_length() -> None:
    ident = bytes(range(20))
    assert encoding.enc_id(ident) == ident
    for n in (19, 21):
        with pytest.raises(EncodingError):
            encoding.enc_id(b"\x00" * n)


def test_pin_utf8() -> None:
    assert encoding.enc_pin("1234") == b"1234"
    assert encoding.enc_pin("pä") == "pä".encode()


def test_timestamp() -> None:
    assert encoding.enc_ts(1) == b"\x00\x00\x00\x01"
    assert encoding.enc_ts(0x01020304) == b"\x01\x02\x03\x04"
    assert encoding.dec_ts(encoding.enc_ts(1_795_000_000)) == 1_795_000_000
    for bad in (-1, 1 << 32):
        with pytest.raises(EncodingError):
            encoding.enc_ts(bad)


# --- point encodings ------------------------------------------------------------------------


def test_ser_is_x_concat_y() -> None:
    s = encoding.ser(ec.G)
    assert len(s) == params.SER_LEN
    assert s == params.Gx.to_bytes(32, "big") + params.Gy.to_bytes(32, "big")


def test_ser_matches_openssl_uncompressed() -> None:
    for _ in range(N_RANDOM):
        k = rand_scalar()
        expected = openssl_point(k, serialization.PublicFormat.UncompressedPoint)
        assert expected[0] == 0x04
        assert encoding.ser(ec.mul_fixed(k)) == expected[1:]


def test_wire_matches_openssl_and_pycryptodome_compressed() -> None:
    for _ in range(N_RANDOM):
        k = rand_scalar()
        point = ec.mul_fixed(k)
        wire = encoding.point_to_wire(point)
        assert len(wire) == params.WIRE_POINT_LEN
        assert wire[0] == (0x02 | (int(point.y) & 1))
        assert wire == openssl_point(k, serialization.PublicFormat.CompressedPoint)
        key = ECC.construct(curve="P-256", point_x=point.x, point_y=point.y)
        assert wire == key.export_key(format="SEC1", compress=True)
        assert encoding.point_from_wire(wire) == point


def test_infinity_rejected() -> None:
    inf = ec.G * params.q
    for fn in (encoding.ser, encoding.point_to_wire):
        with pytest.raises(InvalidPoint):
            fn(inf)
    with pytest.raises(InvalidPoint):
        ec.mul_var(5, inf)


def _x_not_on_curve() -> int:
    """Smallest x for which x^3 + a x + b is a quadratic non-residue mod p."""
    x = 0
    while True:
        rhs = (x**3 + params.a * x + params.b) % params.p
        if rhs != 0 and pow(rhs, (params.p - 1) // 2, params.p) == params.p - 1:
            return x
        x += 1


def test_point_from_wire_rejects_malformed() -> None:
    good = encoding.point_to_wire(ec.mul_fixed(12345))
    bad_inputs = [
        good[:-1],  # too short
        good + b"\x00",  # too long
        b"\x04" + good[1:],  # uncompressed prefix with compressed length
        b"\x00" + good[1:],  # invalid prefix
        b"\x02" + _x_not_on_curve().to_bytes(32, "big"),  # no point with this x
        b"\x02" + params.p.to_bytes(32, "big"),  # x >= p
        b"\x03" + b"\xff" * 32,  # x >= p
    ]
    for data in bad_inputs:
        with pytest.raises(InvalidPoint):
            encoding.point_from_wire(data)


# --- xor / cat ------------------------------------------------------------------------------


def test_xor_and_xor_hash_truncation() -> None:
    ident = bytes(range(20))
    h = bytes(range(100, 132))
    out = encoding.xor_hash(ident, h)
    assert len(out) == 20
    assert out == bytes(i ^ j for i, j in zip(ident, h[:20]))  # leftmost 20 bytes of h
    assert encoding.xor_hash(out, h) == ident
    a32, b32 = bytes(32), b"\xff" * 32
    assert encoding.xor(a32, b32) == b32
    with pytest.raises(EncodingError):
        encoding.xor(bytes(20), bytes(32))
    with pytest.raises(EncodingError):
        encoding.xor_hash(bytes(32), bytes(20))


def test_cat() -> None:
    assert encoding.cat(b"ab", b"", b"c") == b"abc"


# --- hashing --------------------------------------------------------------------------------


def test_H_matches_hashlib_pycryptodome_and_cryptography() -> None:  # noqa: N802
    """D9: H is hashlib SHA-256; cross-checked against two independent implementations."""
    from Crypto.Hash import SHA256
    from cryptography.hazmat.primitives import hashes

    inputs = [b"", b"abc"] + [RNG.randbytes(n) for n in (32, 64, 128, 256, 1000)]
    for m in inputs:
        h = hashing.H(m)
        assert h == hashlib.sha256(m).digest()
        assert h == SHA256.new(m).digest()
        c = hashes.Hash(hashes.SHA256())
        c.update(m)
        assert h == c.finalize()
        assert len(h) == params.HASH_LEN
    # FIPS 180-2 test vector
    assert hashing.H(b"abc").hex() == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_H_q_is_hash_mod_q() -> None:  # noqa: N802
    for n in range(50):
        m = n.to_bytes(4, "big")
        expected = int.from_bytes(hashlib.sha256(m).digest(), "big") % params.q
        assert hashing.H_q(m) == expected
        assert 1 <= hashing.H_q(m) < params.q


def test_H_q_zero_raises(monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: N802
    monkeypatch.setattr(hashing, "_sha256", lambda _d: params.q.to_bytes(32, "big"))
    with pytest.raises(HashToZero):
        hashing.H_q(b"anything")


# --- ec -------------------------------------------------------------------------------------


def test_mul_fixed_equals_mul_var_on_G_and_matches_openssl() -> None:  # noqa: N802
    for _ in range(50):
        k = rand_scalar()
        p_fixed = ec.mul_fixed(k)
        assert ec.points_equal(p_fixed, ec.mul_var(k, ec.G))
        raw = openssl_point(k, serialization.PublicFormat.UncompressedPoint)
        assert (int(p_fixed.x), int(p_fixed.y)) == (
            int.from_bytes(raw[1:33], "big"),
            int.from_bytes(raw[33:], "big"),
        )


def test_mul_fixed_table_path_equals_old_kG_and_openssl() -> None:
    """D8: the generator-table path gives exactly the old ``G * k`` result and OpenSSL's k·G."""
    assert ec._G_TABLE is not None, "fixed-base table path not active"
    assert "table" in ec.FIXED_BASE_IMPL
    g_before = (int(ec._G_TABLE.x), int(ec._G_TABLE.y))
    for k in [1, 2, params.q - 1] + [rand_scalar() for _ in range(200)]:
        new = ec.mul_fixed(k)
        old = ec.G * k  # Step-1..6a implementation (no table)
        assert ec.points_equal(new, old)
        raw = openssl_point(k, serialization.PublicFormat.UncompressedPoint)
        assert (int(new.x), int(new.y)) == (
            int.from_bytes(raw[1:33], "big"),
            int.from_bytes(raw[33:], "big"),
        )
        fallback = ECC.construct(curve=params.CURVE_NAME, d=k).pointQ
        assert ec.points_equal(new, fallback)
    assert (int(ec._G_TABLE.x), int(ec._G_TABLE.y)) == g_before  # generator never mutated


def test_add_and_linearity() -> None:
    assert ec.points_equal(ec.add(ec.G, ec.G), ec.mul_fixed(2))
    for _ in range(20):
        k1, k2 = rand_scalar(), rand_scalar()
        lhs = ec.add(ec.mul_fixed(k1), ec.mul_fixed(k2))
        assert ec.points_equal(lhs, ec.mul_fixed((k1 + k2) % params.q))
        p_var = ec.mul_fixed(rand_scalar())
        assert ec.points_equal(
            ec.mul_var(k1, ec.mul_var(k2, p_var)), ec.mul_var(k1 * k2 % params.q, p_var)
        )


def test_ec_ops_do_not_mutate_inputs() -> None:
    g_before = (int(ec.G.x), int(ec.G.y))
    p1 = ec.mul_fixed(rand_scalar())
    p2 = ec.mul_fixed(rand_scalar())
    p1_before = (int(p1.x), int(p1.y))
    p2_before = (int(p2.x), int(p2.y))
    ec.mul_fixed(rand_scalar())
    ec.mul_var(rand_scalar(), p1)
    ec.add(p1, p2)
    assert (int(ec.G.x), int(ec.G.y)) == g_before
    assert (int(p1.x), int(p1.y)) == p1_before
    assert (int(p2.x), int(p2.y)) == p2_before


@pytest.mark.parametrize("bad", [0, -1, params.q])
def test_ec_scalar_range(bad: int) -> None:
    with pytest.raises(EncodingError):
        ec.mul_fixed(bad)
    with pytest.raises(EncodingError):
        ec.mul_var(bad, ec.G)


def test_decode_point_alias() -> None:
    point = ec.mul_fixed(777)
    assert ec.decode_point(encoding.point_to_wire(point)) == point


# --- instrumented backend -------------------------------------------------------------------


def test_counting_counts_each_kind_once() -> None:
    with counting() as c:
        hashing.H(b"x")
        hashing.H_q(b"y")  # one Th, not two
        ec.mul_fixed(5)
        ec.mul_var(7, ec.G)
        ec.add(ec.G, ec.G)
    assert c == OpCounts(Th=2, Tecm_fixed=1, Tecm_var=1, Teca=1)
    assert c.Tecm == 2
    assert c.as_dict() == {"Th": 2, "Tecm_fixed": 1, "Tecm_var": 1, "Teca": 1}


def test_counting_off_outside_block_and_restored() -> None:
    originals = (hashing.H, hashing.H_q, ec.mul_fixed, ec.mul_var, ec.add)
    with counting() as c:
        pass
    hashing.H(b"x")
    ec.mul_fixed(3)
    assert c == OpCounts()
    assert (hashing.H, hashing.H_q, ec.mul_fixed, ec.mul_var, ec.add) == originals


def test_counting_restores_after_exception_and_refuses_nesting() -> None:
    originals = (hashing.H, hashing.H_q, ec.mul_fixed, ec.mul_var, ec.add)
    with pytest.raises(ValueError):
        with counting():
            raise ValueError("boom")
    assert (hashing.H, hashing.H_q, ec.mul_fixed, ec.mul_var, ec.add) == originals
    with counting():
        with pytest.raises(RuntimeError):
            with counting():
                pass
    assert (hashing.H, hashing.H_q, ec.mul_fixed, ec.mul_var, ec.add) == originals
    assert instrument._active is False


# --- D13: encodings computed once, shared infinity constant ---------------------------------------


def test_enc_point_matches_direct_encodings() -> None:
    rng = random.Random(1313)
    for _ in range(50):
        p = ec.mul_fixed(rng.randrange(1, params.q))
        e = encoding.enc_point(p)
        assert e.point is p
        assert e.x == p.x.to_bytes(32, "big") and e.y == p.y.to_bytes(32, "big")
        assert e.ser == e.x + e.y == encoding.ser(p)
        assert encoding.as_enc(e) is e and encoding.as_enc(p).ser == e.ser


def test_is_infinity_agrees_with_library() -> None:
    p = ec.mul_fixed(12345)
    inf = p + (-p)
    for pt in (p, inf, p.point_at_infinity(), encoding.point_from_wire(encoding.point_to_wire(p))):
        assert encoding.is_infinity(pt) == pt.is_point_at_infinity()
    with pytest.raises(InvalidPoint):
        encoding.enc_point(inf)
    with pytest.raises(InvalidPoint):
        encoding.point_to_wire(inf)
    assert encoding.is_infinity(encoding.INFINITY)  # the shared constant is unchanged


def test_cached_encoding_is_never_stale() -> None:
    from dataclasses import replace

    from bfail.entities import VehicleRecord

    p1, p2 = ec.mul_fixed(11), ec.mul_fixed(22)
    rec = VehicleRecord(id_v=b"\x01" * 20, pu_v=p1, sigma_v=b"")
    assert rec.pu_v_enc.ser == encoding.ser(p1)
    moved = replace(rec, pu_v=p2)  # carries the old EncPoint in: must be recomputed
    assert moved.pu_v_enc.point is p2 and moved.pu_v_enc.ser == encoding.ser(p2)
