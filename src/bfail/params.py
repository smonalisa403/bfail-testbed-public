"""Domain parameters and fixed field lengths (docs/PROTOCOL_SPEC.md, "Parameters" and "Encodings").

Curve: NIST P-256 (secp256r1). Constants are the SEC 2 v2 values. At import time they are checked
for consistency (G on the curve, q·G = infinity) using pycryptodome, so a typo cannot go unnoticed.
The freshness window ΔT is a run-time parameter (config/testbed.yaml) and is NOT defined here.
"""

from __future__ import annotations

from Crypto.PublicKey import ECC

# --- NIST P-256 / secp256r1 (SEC 2 v2, Sec. 2.4.2) ---
p: int = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
a: int = p - 3
b: int = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
q: int = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551  # group order n
Gx: int = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
Gy: int = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

CURVE_NAME = "P-256"

# --- Fixed encoding lengths in bytes ---
SCALAR_LEN = 32  # private keys, R_J, S_I, SIGN
COORD_LEN = 32  # P_x, P_y inside a hash
SER_LEN = 64  # ser(P) = x || y
WIRE_POINT_LEN = 33  # SEC1 compressed point on the wire
ID_LEN = 20  # ID_VEH, ID_RSU (160 bits)
TS_LEN = 4  # T1, T2, RTS (unsigned Unix seconds)
R1_LEN = 32  # random nonce R1
HASH_LEN = 32  # SHA-256 output


def _self_check() -> None:
    """Fail loudly if the constants above disagree with the library's P-256."""
    if (Gy * Gy - (Gx * Gx * Gx + a * Gx + b)) % p != 0:
        raise RuntimeError("P-256 constants: G is not on the curve")
    lib_g = ECC.construct(curve=CURVE_NAME, d=1).pointQ
    if (int(lib_g.x), int(lib_g.y)) != (Gx, Gy):
        raise RuntimeError("P-256 constants: G differs from pycryptodome")
    if not (lib_g * q).is_point_at_infinity():
        raise RuntimeError("P-256 constants: q is not the order of G")


_self_check()
