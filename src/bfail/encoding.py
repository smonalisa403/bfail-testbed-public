"""Canonical encodings for ALL hashing, XOR and wire messages (docs/PROTOCOL_SPEC.md, Encodings).

| Item                         | Encoding                                              |
|------------------------------|-------------------------------------------------------|
| scalar                       | 32 bytes big-endian, value in [1, q-1]                |
| ser(P) inside a hash         | x || y, 32 bytes each, no prefix (64 bytes)           |
| P_x, P_y inside a hash       | 32 bytes big-endian                                   |
| point on the wire            | SEC1 compressed, 33 bytes; validated on receive       |
| ID_VEH, ID_RSU               | fixed 20 bytes                                        |
| PIN                          | UTF-8                                                 |
| T1, T2, RTS                  | 4 bytes big-endian unsigned Unix seconds              |

Nothing in this module counts as a protocol operation (Th/Tecm/Teca).

D13 (implementation only; math and every hash input unchanged, verified by golden vectors):
- pycryptodome does not cache affine coordinates: every ``P.x`` / ``P.y`` / ``P.xy`` runs a full
  projective -> affine conversion (a field inversion). ``enc_point`` reads ``P.xy`` ONCE and keeps
  the encodings (x, y, ser = x || y) in an ``EncPoint`` that callers carry and reuse.
- The point-at-infinity check compares with ONE shared constant (``INFINITY``) instead of letting
  the library build a fresh ``EccPoint(0, 0)`` on every check. Same C comparison, same result.
"""

from __future__ import annotations

from dataclasses import dataclass

from Crypto.PublicKey import ECC
from Crypto.PublicKey.ECC import EccPoint

from . import params
from .errors import EncodingError, InvalidPoint

# --- scalars ---------------------------------------------------------------------------------


def enc_scalar(k: int) -> bytes:
    """Encode a scalar in [1, q-1] as 32 bytes big-endian."""
    k = int(k)
    if not 1 <= k < params.q:
        raise EncodingError("scalar out of range [1, q-1]")
    return k.to_bytes(params.SCALAR_LEN, "big")


def dec_scalar(data: bytes) -> int:
    """Decode 32 bytes big-endian to an int. NO range check: callers check (e.g. S' in Step-5)."""
    if len(data) != params.SCALAR_LEN:
        raise EncodingError(f"scalar must be {params.SCALAR_LEN} bytes, got {len(data)}")
    return int.from_bytes(data, "big")


# --- identities, PIN, timestamps -------------------------------------------------------------


def enc_id(identity: bytes) -> bytes:
    """Return a 20-byte identity unchanged; reject any other length."""
    if len(identity) != params.ID_LEN:
        raise EncodingError(f"ID must be {params.ID_LEN} bytes, got {len(identity)}")
    return bytes(identity)


def id_from_name(name: str) -> bytes:
    """Map an RSU name (e.g. "RSU-A") to a 20-byte ID: ASCII, zero-padded on the right.

    Testbed convention (DECISIONS.md D7); the paper only fixes the length.
    """
    try:
        raw = name.encode("ascii")
    except UnicodeEncodeError as exc:
        raise EncodingError("ID name must be ASCII") from exc
    if not 1 <= len(raw) <= params.ID_LEN:
        raise EncodingError(f"ID name must be 1..{params.ID_LEN} ASCII bytes")
    return raw.ljust(params.ID_LEN, b"\x00")


def enc_pin(pin: str) -> bytes:
    """PIN as UTF-8 bytes."""
    return pin.encode("utf-8")


def enc_ts(t: int) -> bytes:
    """Unix seconds as 4 bytes big-endian unsigned."""
    t = int(t)
    if not 0 <= t < 1 << (8 * params.TS_LEN):
        raise EncodingError("timestamp out of 32-bit unsigned range")
    return t.to_bytes(params.TS_LEN, "big")


def dec_ts(data: bytes) -> int:
    """Decode a 4-byte big-endian unsigned timestamp."""
    if len(data) != params.TS_LEN:
        raise EncodingError(f"timestamp must be {params.TS_LEN} bytes, got {len(data)}")
    return int.from_bytes(data, "big")


# --- points ----------------------------------------------------------------------------------


def enc_coord(c: int) -> bytes:
    """A field element (point coordinate) as 32 bytes big-endian."""
    c = int(c)
    if not 0 <= c < params.p:
        raise EncodingError("coordinate out of range [0, p-1]")
    return c.to_bytes(params.COORD_LEN, "big")


# Shared point at infinity (D13). Only ever compared against, never mutated (no in-place ops).
INFINITY: EccPoint = EccPoint(0, 0, params.CURVE_NAME)


def is_infinity(point: EccPoint) -> bool:
    """P == point at infinity; the same C comparison as ``EccPoint.is_point_at_infinity`` (D13)."""
    return bool(point == INFINITY)


@dataclass(frozen=True)
class EncPoint:
    """A point with its encodings, computed once (D13): x, y (32 B each) and ser = x || y."""

    point: EccPoint
    x: bytes
    y: bytes
    ser: bytes


def enc_point(point: EccPoint) -> EncPoint:
    """One affine conversion (``P.xy``) -> all encodings of P. Rejects the point at infinity."""
    if is_infinity(point):
        raise InvalidPoint("cannot serialise the point at infinity")
    px, py = point.xy
    xb, yb = enc_coord(px), enc_coord(py)
    return EncPoint(point=point, x=xb, y=yb, ser=xb + yb)


def as_enc(point: EccPoint | EncPoint) -> EncPoint:
    """Pass an ``EncPoint`` through unchanged; encode a bare ``EccPoint`` once."""
    return point if isinstance(point, EncPoint) else enc_point(point)


def ser(point: EccPoint) -> bytes:
    """ser(P) = x || y (64 bytes, no prefix), used inside hashes. One affine conversion."""
    return enc_point(point).ser


def point_to_wire(point: EccPoint) -> bytes:
    """SEC1 compressed encoding (33 bytes): 0x02/0x03 (parity of y) || x. One affine conversion."""
    if is_infinity(point):
        raise InvalidPoint("cannot encode the point at infinity")
    px, py = point.xy
    prefix = 0x02 | (int(py) & 1)
    return bytes([prefix]) + enc_coord(px)


def point_from_wire(data: bytes) -> EccPoint:
    """Decode a 33-byte SEC1 compressed point, check it is on P-256 and not infinity (Tpd)."""
    if len(data) != params.WIRE_POINT_LEN:
        raise InvalidPoint(f"wire point must be {params.WIRE_POINT_LEN} bytes, got {len(data)}")
    if data[0] not in (0x02, 0x03):
        raise InvalidPoint("wire point prefix must be 0x02 or 0x03")
    if int.from_bytes(data[1:], "big") >= params.p:
        raise InvalidPoint("x coordinate >= p")
    try:
        point = ECC.import_key(bytes(data), curve_name=params.CURVE_NAME).pointQ
    except (ValueError, TypeError, IndexError) as exc:
        raise InvalidPoint("not a point on P-256") from exc
    if is_infinity(point):
        raise InvalidPoint("point at infinity")
    return point


# --- byte helpers ----------------------------------------------------------------------------


def cat(*parts: bytes) -> bytes:
    """|| : plain concatenation of fixed-length encodings."""
    return b"".join(parts)


def xor(x: bytes, y: bytes) -> bytes:
    """Bytewise XOR of two equal-length byte strings."""
    if len(x) != len(y):
        raise EncodingError(f"xor of unequal lengths {len(x)} and {len(y)}")
    return bytes(i ^ j for i, j in zip(x, y))


def xor_hash(data: bytes, h: bytes) -> bytes:
    """data XOR h, where h is a hash at least as long as data.

    # INTERPRETATION: X ⊕ Y of different lengths — truncate the hash to the length of the other
    # operand, keeping its leftmost bytes (docs/PROTOCOL_SPEC.md, Encodings). Used e.g. for
    # M_A = ID_V ⊕ H(X_x)[:20].
    """
    if len(h) < len(data):
        raise EncodingError("hash operand shorter than data operand")
    return xor(data, h[: len(data)])
