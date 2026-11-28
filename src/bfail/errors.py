"""Exceptions for B-FAIL. Every verification failure raises one of these; nothing returns False."""

from __future__ import annotations


class BFailError(Exception):
    """Base class for all B-FAIL errors."""


class EncodingError(BFailError):
    """A value cannot be encoded/decoded in its canonical fixed-length form."""


class InvalidPoint(BFailError):
    """A received point is malformed, not on P-256, or the point at infinity."""


class HashToZero(BFailError):
    """H_q(m) evaluated to 0 (negligible probability; docs/PROTOCOL_SPEC.md, Parameters)."""


class LoginFailed(BFailError):
    """OBU login: recomputed O' does not equal the stored O_V (Sec. IV-C)."""


class TimestampError(BFailError):
    """|now - T| > ΔT for T1 (RSU Step-2) or T2 (vehicle Step-5)."""


class UnknownVehicle(BFailError):
    """ID' not in the credential store, or the stored PU_V differs from PU_V in MSG1 (Step-2)."""


class MDMismatch(BFailError):
    """RSU Step-3: recomputed M'_D does not equal M_D."""


class MFMismatch(BFailError):
    """Vehicle Step-5: recomputed M'_F does not equal M_F."""


class SignatureInvalid(BFailError):
    """SIGN_V (Step-3) or SIGN_R (Step-5) check failed, or S' was out of range."""


class RSUKeyMismatch(BFailError):
    """Vehicle Step-5: PU_R in MSG2 differs from the PU_R taken from the beacon/static list."""


class ReplayDetected(BFailError):
    """Optional RSU replay cache (testbed addition, default OFF): MSG1 seen before within ΔT."""


class FramingError(BFailError):
    """Wire frame malformed: unknown type, wrong length, or truncated (messages.py)."""


class RemoteError(BFailError):
    """The peer answered with an ERROR frame; ``name`` is the peer's exception class name."""

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.name = name
