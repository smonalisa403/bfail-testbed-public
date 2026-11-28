"""Correctness of the E1 comparison rows in bench/primitives.py (Tbp, Tex, Tmi, Taes, Tecies).

Exercises the exact functions the benchmark times. No timing assertions.
"""

from __future__ import annotations

import secrets
import sys
from pathlib import Path

import gmpy2
import pytest
from cryptography.hazmat.primitives.asymmetric import ec as cec

REPO = Path(__file__).resolve().parents[1]
BENCH = REPO / "bench"
if str(BENCH) not in sys.path:
    sys.path.insert(0, str(BENCH))

import primitives as pr  # noqa: E402

from bfail import ec, params  # noqa: E402

SAMPLES = 5


# --- AES-256-GCM


def test_aes_round_trip_and_sizes() -> None:
    for _ in range(SAMPLES):
        k, nonce, m = pr.aes_enc_input()
        assert (len(k), len(nonce), len(m)) == (32, 12, 128)
        ct, tag = pr.aes_enc((k, nonce, m))
        assert pr.aes_dec((k, nonce, ct, tag)) == m


def test_aes_dec_input_decrypts() -> None:
    assert len(pr.aes_dec(pr.aes_dec_input())) == pr.SYM_LEN


def test_aes_tampered_tag_rejected() -> None:
    k, nonce, ct, tag = pr.aes_dec_input()
    with pytest.raises(ValueError):
        pr.aes_dec((k, nonce, ct, bytes([tag[0] ^ 1]) + tag[1:]))


# --- ECIES-P256


def test_ecies_round_trip_and_length() -> None:
    for _ in range(SAMPLES):
        sk = pr.rand_scalar()
        m = secrets.token_bytes(pr.SYM_LEN)
        blob = pr.ecies_enc(ec.mul_fixed(sk), pr.rand_scalar(), secrets.token_bytes(12), m)
        assert len(blob) == 33 + 12 + 128 + 16
        assert pr.ecies_dec(sk, blob) == m


def test_ecies_bench_inputs() -> None:
    pk, e, nonce, m = pr.ecies_enc_input()
    assert len(pr.ecies_enc(pk, e, nonce, m)) == 189
    sk, blob = pr.ecies_dec_input()
    assert len(pr.ecies_dec(sk, blob)) == pr.SYM_LEN


def test_ecies_wrong_key_or_tamper_rejected() -> None:
    sk, blob = pr.ecies_dec_input()
    with pytest.raises(ValueError):
        pr.ecies_dec(pr.rand_scalar(), blob)
    with pytest.raises(ValueError):
        pr.ecies_dec(sk, blob[:-1] + bytes([blob[-1] ^ 1]))


def test_ecies_shared_secret_matches_openssl() -> None:
    """Z = e·PK from pycryptodome equals OpenSSL ECDH (independent implementation)."""
    curve = cec.SECP256R1()
    for _ in range(SAMPLES):
        sk, e = pr.rand_scalar(), pr.rand_scalar()
        pk = ec.mul_fixed(sk)
        z = ec.mul_var(e, pk)
        ossl = cec.derive_private_key(e, curve).exchange(
            cec.ECDH(), cec.derive_private_key(sk, curve).public_key()
        )
        assert int(z.x).to_bytes(32, "big") == ossl


# --- Tex / Tmi


def test_tex_input_shape_and_powmod_identity() -> None:
    for _ in range(SAMPLES):
        b, e, m = pr.tex_input()
        assert m.bit_length() == 3072 and m % 2 == 1
        assert e.bit_length() == 256
        assert 0 <= b < m
        r = pr.tex((b, e, m))
        assert int(r) == pow(int(b), int(e), int(m))
        # b^(e1+e2) == b^e1 * b^e2 (mod m)
        e2 = gmpy2.mpz(secrets.randbits(256))
        assert pr.tex((b, e + e2, m)) == (r * pr.tex((b, e2, m))) % m


def test_tmi_identity() -> None:
    n = params.q
    for _ in range(SAMPLES):
        a = gmpy2.mpz(pr.rand_scalar())
        inv = pr.tmi(a)
        assert (a * inv) % n == 1
        assert int(inv) == pow(int(a), -1, n)


# --- Tbp (optional library)


def _gt_pow(bls: object, g: object, k: int) -> object:
    """g^k in GT by square-and-multiply (GT is written multiplicatively: ``*``)."""
    acc = bls.GT.one()  # type: ignore[attr-defined]
    for bit in bin(k)[2:]:
        acc = acc * acc
        if bit == "1":
            acc = acc * g
    return acc


def test_pairing_bilinearity() -> None:
    bls = pytest.importorskip("py_arkworks_bls12381")
    for _ in range(3):
        p, q = pr.bls_g1_g2(bls)
        a, b = secrets.randbits(32) | 1, secrets.randbits(32) | 1
        lhs = bls.GT.pairing(p * bls.Scalar(a), q * bls.Scalar(b))
        assert lhs == _gt_pow(bls, bls.GT.pairing(p, q), a * b)
    # full-size scalars: e(aP, bQ) == e(abP, Q) == e(P, abQ)
    p, q = pr.bls_g1_g2(bls)
    sa = bls.Scalar.from_le_bytes_mod_order(secrets.token_bytes(64))
    sb = bls.Scalar.from_le_bytes_mod_order(secrets.token_bytes(64))
    e_ab = bls.GT.pairing(p * sa, q * sb)
    assert e_ab == bls.GT.pairing(p * (sa * sb), q) == bls.GT.pairing(p, q * (sa * sb))
    assert e_ab != bls.GT.one()


# --- bench list


def test_comparison_benches_run_without_bls() -> None:
    benches = pr.comparison_benches(None)
    names = [b.name for b in benches]
    assert names == ["Tex", "Tmi", "Taes_enc", "Taes_dec", "Tecies_enc", "Tecies_dec"]
    for b in benches:
        b.fn(b.make_input())


def test_comparison_benches_with_bls() -> None:
    bls = pytest.importorskip("py_arkworks_bls12381")
    benches = pr.comparison_benches(bls)
    assert benches[0].name == "Tbp"
    benches[0].fn(benches[0].make_input())
