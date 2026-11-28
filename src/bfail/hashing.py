"""Hash functions (docs/PROTOCOL_SPEC.md, Parameters).

H   = SHA-256 (32-byte output)                       -> one Th
H_q = int.from_bytes(H(m), "big") mod q, reject 0   -> one Th

Protocol code must call these through the module attribute (``hashing.H(...)``) so that
``bfail.instrument.counting()`` can count them.
"""

from __future__ import annotations

import hashlib

from . import params
from .errors import HashToZero


def _sha256(data: bytes) -> bytes:
    """Raw SHA-256 digest (stdlib hashlib, DECISIONS.md D9). Not counted; H and H_q are."""
    return hashlib.sha256(data).digest()


def H(data: bytes) -> bytes:  # noqa: N802 - name follows the paper
    """H(m) = SHA-256(m), 32 bytes."""
    return _sha256(data)


def H_q(data: bytes) -> int:  # noqa: N802 - name follows the paper
    """H_q(m) = int(H(m)) mod q; raises HashToZero if the result is 0."""
    value = int.from_bytes(_sha256(data), "big") % params.q
    if value == 0:
        raise HashToZero("H_q(m) == 0")
    return value
