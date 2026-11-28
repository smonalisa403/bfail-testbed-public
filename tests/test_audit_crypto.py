"""Independent re-derivation of B-FAIL from the specification (docs/PROTOCOL_SPEC.md).

Nothing here reuses the code under test for the check itself:
- P-256 arithmetic is an independent pure-Python affine implementation (``_add`` / ``_mul``);
  the domain parameters are compared with values written from FIPS 186-4 D.1.2.3 / SEC 2 v2
  (p is built from its defining formula).
- Every hash input is rebuilt with ``hashlib`` from the equations in docs/PROTOCOL_SPEC.md and
  encodings (ser(P) = x || y, scalars and coordinates 32 B big-endian, IDs 20 B, T 4 B).
The protocol functions run once per handshake; their outputs (MSG1, MSG2, SK, SK', login) are
compared field by field with the independent values, and the two signature equations and
SK == SK' are checked with the independent arithmetic.

Known-answer tests: k = 1, 2, 3, n-1 and the first NIST CAVS ECC CDH P-256 vector (k·G and k·P),
on bfail.ec (pycryptodome) and on OpenSSL (pyca/cryptography). Run this file on both hosts.
"""

from __future__ import annotations

import hashlib
import random

import gmpy2
import pytest
from Crypto.PublicKey._point import _curves
from Crypto.PublicKey.ECC import EccPoint
from cryptography.hazmat.primitives.asymmetric import ec as cec

from bfail import ec, messages, params, protocol
from bfail.encoding import id_from_name

# --- independent P-256 (FIPS 186-4 D.1.2.3) ----------------------------------------

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
G = (GX, GY)
INF = None  # point at infinity


def _on_curve(pt: tuple[int, int]) -> bool:
    x, y = pt
    return (y * y - (x * x * x + A * x + B)) % P == 0


def _add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is INF:
        return p2
    if p2 is INF:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return INF
    if p1 == p2:
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def _mul(k: int, pt: tuple[int, int] | None) -> tuple[int, int] | None:
    acc = INF
    for bit in bin(k)[2:]:
        acc = _add(acc, acc)
        if bit == "1":
            acc = _add(acc, pt)
    return acc


def _xy(p: EccPoint) -> tuple[int, int]:
    return int(p.x), int(p.y)


def _ser(pt: tuple[int, int]) -> bytes:
    return pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def _sec1(pt: tuple[int, int]) -> bytes:
    return bytes([2 | (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def _h(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def _hq(*parts: bytes) -> int:
    return int.from_bytes(_h(*parts), "big") % N


def _x(a: bytes, b: bytes) -> bytes:
    assert len(a) == len(b), (len(a), len(b))
    return bytes(i ^ j for i, j in zip(a, b))


def _s32(k: int) -> bytes:
    return k.to_bytes(32, "big")


def _t4(t: int) -> bytes:
    return t.to_bytes(4, "big")


# --- B: curve parameters and known answers ----------------------------------------


def test_domain_parameters_are_secp256r1() -> None:
    assert (params.p, params.a, params.b, params.q, params.Gx, params.Gy) == (P, A, B, N, GX, GY)
    c = _curves["P-256"]  # the library's own curve, the one bfail.ec multiplies on
    assert (int(c.p), int(c.b), int(c.order), int(c.Gx), int(c.Gy)) == (P, B, N, GX, GY)
    assert _on_curve(G)
    assert _mul(N, G) is INF
    # cofactor h = 1: n is prime and #E = h·n lies in the Hasse interval, which with n > p/2
    # leaves only h = 1.
    assert gmpy2.is_prime(N, 50)
    lo, hi = P + 1 - 2 * gmpy2.isqrt(P) - 2, P + 1 + 2 * gmpy2.isqrt(P) + 2
    assert lo <= N <= hi and 2 * N > hi


NIST_D = 0x7D7DC5F71EB29DDAF80D6214632EEAE03D9058AF1FB6D22ED80BADB62BC1A534
KAT_G = {  # k -> k·G (k = 2, 3: published P-256 point-multiplication vectors; NIST_D: CAVS QIUT)
    1: (GX, GY),
    2: (0x7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978,
        0x07775510DB8ED040293D9AC69F7430DBBA7DADE63CE982299E04B79D227873D1),
    3: (0x5ECBE4D1A6330A44C8F7EF951D4BF165E6C6B721EFADA985FB41661BC6E7FD6C,
        0x8734640C4998FF7E374B06CE1A64A2ECD82AB036384FB83D9A79B127A27D5032),
    N - 1: (GX, P - GY),
    NIST_D: (0xEAD218590119E8876B29146FF89CA61770C4EDBBF97D38CE385ED281D8A6B230,
             0x28AF61281FD35E2FA7002523ACC85A429CB06EE6648325389F59EDFCE1405141),
}  # fmt: skip
CDH_Q = (0x700C48F77F56584C5CC632CA65640DB91B6BACCE3A4DF6B42CE7CC838833D287,
         0xDB71E509E3FD9B060DDB20BA5C51DCC5948D46FBF640DFE0441782CAB85FA4AC)  # fmt: skip
CDH_Z = 0x46FC62106420FF012E54A434FBDD2D25CCC5852060561E68040DD7778997BD7B


@pytest.mark.parametrize("k", list(KAT_G))
def test_kat_k_times_g(k: int) -> None:
    want = KAT_G[k]
    assert _mul(k, G) == want  # independent arithmetic
    assert _xy(ec.mul_fixed(k)) == want  # fixed-base table path (D8)
    assert _xy(ec.mul_var(k, ec.G)) == want  # variable-base path on the same point
    o = cec.derive_private_key(k, cec.SECP256R1()).public_key().public_numbers()
    assert (o.x, o.y) == want  # OpenSSL


def test_kat_nist_cdh_k_times_p() -> None:
    q = EccPoint(*CDH_Q, "P-256")
    assert _mul(NIST_D, CDH_Q)[0] == CDH_Z
    assert int(ec.mul_var(NIST_D, q).x) == CDH_Z
    peer = cec.EllipticCurvePublicNumbers(*CDH_Q, cec.SECP256R1()).public_key()
    z = cec.derive_private_key(NIST_D, cec.SECP256R1()).exchange(cec.ECDH(), peer)
    assert int.from_bytes(z, "big") == CDH_Z


def test_random_scalars_agree_with_independent_arithmetic() -> None:
    rng = random.Random(20261125)
    for _ in range(20):
        k = rng.randrange(1, N)
        pt = _mul(rng.randrange(1, N), G)
        assert _xy(ec.mul_fixed(k)) == _mul(k, G)
        assert _xy(ec.mul_var(k, EccPoint(*pt, "P-256"))) == _mul(k, pt)


# --- A: protocol vs spec, re-derived independently ---------------------------------------------


@pytest.mark.parametrize("seed", range(20))
def test_handshake_matches_spec_and_equations(seed: int) -> None:
    rng = random.Random(seed)
    sc = lambda: rng.randrange(1, N)  # noqa: E731
    pr_ra, pr_r, pr_v, r_j, s_i = sc(), sc(), sc(), sc(), sc()
    id_v = bytes(rng.randrange(256) for _ in range(20))
    pin = f"{rng.randrange(10000):04d}"
    r1 = bytes(rng.randrange(256) for _ in range(32))
    t1 = 1_800_000_000 + rng.randrange(10**6)
    t2 = t1 + 1

    ra = protocol.ra_init(pr_ra)
    rsu, _ = protocol.register_rsu(ra, id_from_name("RSU-B"), pr_r, t1)
    obu, rec = protocol.register_vehicle(ra, id_v, pr_v, pin, r1)

    # registration (vehicle side) and login, Sec. IV-B.2 / IV-C
    pu_v, pu_r = _mul(pr_v, G), _mul(pr_r, G)
    pid_v = _h(id_v, _s32(pr_v))
    assert obu.pid_v == pid_v
    assert obu.m_v == _x(_h(id_v, pin.encode()), _s32(pr_v))
    assert obu.n_v == _x(r1, _h(_s32(pr_v)))
    assert obu.o_v == _h(pid_v, _s32(pr_v), r1)
    sess = protocol.obu_login(obu, id_v, pin)
    pr_p = _x(_h(id_v, pin.encode()), obu.m_v)
    r1_p = _x(obu.n_v, _h(pr_p))
    assert _h(obu.pid_v, pr_p, r1_p) == obu.o_v and int.from_bytes(pr_p, "big") == sess.pr_v

    # Step-1
    msg1, vst = protocol.vehicle_step1(sess, rsu.pu_r_enc, r_j, t1)
    X, Y = _mul(r_j, pu_r), _mul(r_j, G)
    tid = _h(id_v, _s32(r_j))
    m_a = _x(id_v, _h(X[0].to_bytes(32, "big"))[:20])
    m_b = _h(_ser(pu_v), id_v, X[1].to_bytes(32, "big"))
    m_c = _x(tid, m_b)
    m_d = _h(tid, _ser(pu_r), _ser(X), _t4(t1))
    h1 = _hq(m_d, tid, _t4(t1))
    sign_v = (h1 * r_j + pr_v) % N
    assert (_xy(msg1.y), msg1.m_a, msg1.m_c, msg1.m_d, msg1.sign_v, _xy(msg1.pu_v), msg1.t1) == (
        Y, m_a, m_c, m_d, sign_v, pu_v, t1)  # fmt: skip
    assert len(m_a) == 20 and len(m_c) == 32
    # wire: Y(33) ‖ M_A ‖ M_C ‖ M_D ‖ SIGN_V(32) ‖ PU_V(33) ‖ T1(4) = 186 B
    assert messages.encode_msg1(msg1) == b"".join(
        (_sec1(Y), m_a, m_c, m_d, _s32(sign_v), _sec1(pu_v), _t4(t1)))  # fmt: skip
    msg1 = messages.decode_msg1(messages.encode_msg1(msg1))  # RSU sees the decoded points

    # Steps 2–4 (RSU)
    st = protocol.rsu_step2(rsu, msg1, t1, 2, {id_v: rec})
    st = protocol.rsu_step3(rsu, msg1, st)
    msg2, sk = protocol.rsu_step4(rsu, st, s_i, t2)
    Xp = _mul(pr_r, Y)
    assert Xp == X  # X' = PR_R·Y = R_J·PU_R
    Z = _mul(s_i, G)
    m_e = _x(_s32(s_i), _h(_ser(Xp)))
    m_f = _h(tid, _ser(pu_r), _ser(Z), _t4(t2))
    sk_ind = _h(id_v, _ser(Z), _ser(Xp), _t4(t1), _t4(t2))
    h2 = _hq(m_f, sk_ind, m_e, _t4(t2))
    sign_r = (h2 * s_i + pr_r) % N
    assert (msg2.m_e, msg2.m_f, msg2.sign_r, _xy(msg2.pu_r), msg2.t2, sk) == (
        m_e, m_f, sign_r, pu_r, t2, sk_ind)  # fmt: skip
    assert messages.encode_msg2(msg2) == b"".join(
        (m_e, m_f, _s32(sign_r), _sec1(pu_r), _t4(t2)))  # fmt: skip

    # the two verification equations, with the independent arithmetic
    assert _mul(sign_v, G) == _add(_mul(h1, Y), pu_v)  # SIGN_V·G == h1·Y + PU_V
    assert _mul(sign_r, G) == _add(_mul(h2, Z), pu_r)  # SIGN_R·G == h2·Z' + PU_R (Z' = Z)

    # Step-5 and SK == SK'
    msg2 = messages.decode_msg2(messages.encode_msg2(msg2))
    sk_p = protocol.vehicle_step5(vst, msg2, t2, 2)
    s_p = int.from_bytes(_x(msg2.m_e, _h(_ser(X))), "big")
    assert s_p == s_i and _mul(s_p, G) == Z
    assert sk_p == sk == sk_ind
