"""P-256 point arithmetic on pycryptodome ``EccPoint`` (docs/PROTOCOL_SPEC.md, operation counts).

| Function    | Paper symbol | Meaning                          |
|-------------|--------------|----------------------------------|
| mul_fixed   | Tecm (fixed) | k·G, generator base              |
| mul_var     | Tecm (var)   | k·P, arbitrary base point        |
| add         | Teca         | P + Q                            |
| decode_point| Tpd          | wire decode + validate (not counted in the paper) |

Fixed base (DECISIONS.md D8): pycryptodome keeps a precomputed table for each curve's own generator
object (``Crypto.PublicKey._point._curves[name].G``; ``ECC.construct`` uses the same object). A
generator built some other way, e.g. ``ECC.construct(d=1).pointQ``, has the same coordinates but
does NOT use the table (measured during development: ~164 µs vs ~33 µs on the laptop). ``mul_fixed``
therefore multiplies the library's own generator object; if that internal registry is ever
unavailable it falls back to ``ECC.construct(curve, d=k).pointQ`` (also table-based).
``FIXED_BASE_IMPL`` records the active path. The result is k·G either way (cross-checked against
OpenSSL in tests/test_encoding.py); only the speed differs. ``mul_fixed`` and ``mul_var`` are
benchmarked separately (E1).

Only the non-mutating operators ``*`` and ``+`` are used (they return new points); the in-place
``*=`` / ``+=`` would modify the operand and are never used.

Protocol code must call these through the module attribute (``ec.mul_fixed(...)``) so that
``bfail.instrument.counting()`` can count them.
"""

from __future__ import annotations

from Crypto.PublicKey import ECC
from Crypto.PublicKey.ECC import EccPoint

from . import params
from .encoding import is_infinity, point_from_wire
from .errors import EncodingError, InvalidPoint

G: EccPoint = ECC.construct(curve=params.CURVE_NAME, d=1).pointQ  # value of G (no table, D8)
q: int = params.q


def _library_generator() -> EccPoint | None:
    """pycryptodome's own generator object for the curve (carries the fixed-base table), or None."""
    try:
        from Crypto.PublicKey._point import _curves
    except ImportError:  # pragma: no cover - internal module layout changed
        return None
    try:
        g = _curves[params.CURVE_NAME].G
    except (KeyError, AttributeError):  # pragma: no cover
        return None
    if (int(g.x), int(g.y)) != (params.Gx, params.Gy):
        raise RuntimeError("pycryptodome generator differs from the P-256 constants")
    return g


_G_TABLE: EccPoint | None = _library_generator()
FIXED_BASE_IMPL: str = (
    "pycryptodome _curves['P-256'].G * k (precomputed generator table)"
    if _G_TABLE is not None
    else "ECC.construct(curve='P-256', d=k).pointQ (fallback)"
)

decode_point = point_from_wire


def _scalar(k: int) -> int:
    k = int(k)
    if not 1 <= k < q:
        raise EncodingError("scalar out of range [1, q-1]")
    return k


def mul_fixed(k: int) -> EccPoint:
    """k·G (Tecm, fixed base) via the library's precomputed generator table (D8)."""
    k = _scalar(k)
    if _G_TABLE is not None:
        return _G_TABLE * k  # __mul__ copies; the library's generator object is never mutated
    return ECC.construct(curve=params.CURVE_NAME, d=k).pointQ  # pragma: no cover


def mul_var(k: int, point: EccPoint) -> EccPoint:
    """k·P (Tecm, variable base)."""
    if is_infinity(point):  # shared constant, no per-call EccPoint(0, 0) (D13)
        raise InvalidPoint("base point is the point at infinity")
    return point * _scalar(k)


def add(p1: EccPoint, p2: EccPoint) -> EccPoint:
    """P + Q (Teca)."""
    return p1 + p2


def points_equal(p1: EccPoint, p2: EccPoint) -> bool:
    """Point equality (not a counted operation)."""
    return bool(p1 == p2)
