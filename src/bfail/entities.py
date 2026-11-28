"""State held by the RA, RSUs and vehicles, and the decoded protocol messages (Sec. IV).

Frozen dataclasses. Wire encoding of MSG1/MSG2 is handled separately (messages.py); here points
are already-decoded ``EccPoint`` objects.

D13: long-lived public keys carry their encodings (``EncPoint``: x, y, ser), computed once where the
key enters (RSU registration / state load, OBU registration / state load, login, store record), and
per-handshake states carry the encodings of X / X' computed once in Step-1 / Step-2. The only logic
here is filling those caches in ``__post_init__``; a precomputed ``EncPoint`` is kept only if it
wraps the very same point object, otherwise it is recomputed (never stale).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from Crypto.PublicKey.ECC import EccPoint

from .encoding import EncPoint, enc_point


def _fill_enc(obj: object, name: str, point: EccPoint) -> None:
    """Set ``obj.<name>`` to the EncPoint of ``point`` (frozen dataclass; D13).

    A precomputed EncPoint is kept only if it wraps this very point object; otherwise (none given,
    or a stale one carried over by ``dataclasses.replace(..., pu_v=other)``) it is recomputed, so a
    cache can never disagree with its point.
    """
    cur = getattr(obj, name, None)
    if cur is None or cur.point is not point:
        object.__setattr__(obj, name, enc_point(point))


def _cache(default_none: bool = False) -> EncPoint:
    """A cache field excluded from __init__ (computed) or optional (precomputed may be passed)."""
    if default_none:
        return field(default=None, repr=False, compare=False)  # type: ignore[return-value]
    return field(init=False, default=None, repr=False, compare=False)  # type: ignore[return-value]


# --- RA ----------------------------------------------------------------------------------------


@dataclass(frozen=True)
class RAState:
    """Registration Authority key pair (Sec. IV-A)."""

    pr_ra: int
    pu_ra: EccPoint


# --- RSU ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class RSURecord:
    """What the RA stores for an RSU: ⟨C_R, PID_R, RTS⟩ (Sec. IV-B.1 Step-2)."""

    c_r: bytes
    pid_r: bytes
    rts: int


@dataclass(frozen=True)
class RSUState:
    """RSU long-term state: own keys plus stored ⟨PID_R, C_R, σ_R⟩ (Sec. IV-B.1 Step-3)."""

    id_r: bytes
    pr_r: int
    pu_r: EccPoint
    pid_r: bytes
    c_r: bytes
    sigma_r: bytes
    pu_r_enc: EncPoint = _cache()  # D13: encodings of PU_R, computed once

    def __post_init__(self) -> None:
        _fill_enc(self, "pu_r_enc", self.pu_r)


# --- Vehicle -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class VehicleRecord:
    """Credential-store row ⟨ID_V, PU_V, σ_V⟩ (Sec. IV-B.2 Step-2).

    TESTBED: a local credential store replaces the Hyperledger Fabric lookup.
    """

    id_v: bytes
    pu_v: EccPoint
    sigma_v: bytes
    pu_v_enc: EncPoint | None = _cache(default_none=True)  # D13; the sqlite store passes it in

    def __post_init__(self) -> None:
        _fill_enc(self, "pu_v_enc", self.pu_v)


@dataclass(frozen=True)
class OBUState:
    """What the OBU stores after registration (Sec. IV-B.2 Step-3): ⟨PID_V, M_V, N_V, O_V⟩.

    TESTBED ASSUMPTION (DECISIONS.md D4): the OBU additionally stores PU_V and σ_V.
    ID_V and the PIN are not stored; they are entered at login.
    """

    pid_v: bytes
    m_v: bytes
    n_v: bytes
    o_v: bytes
    pu_v: EccPoint  # TESTBED ASSUMPTION (D4)
    sigma_v: bytes  # TESTBED ASSUMPTION (D4)
    pu_v_enc: EncPoint = _cache()  # D13: encodings of PU_V, computed once

    def __post_init__(self) -> None:
        _fill_enc(self, "pu_v_enc", self.pu_v)


@dataclass(frozen=True)
class VehicleSession:
    """Result of a successful OBU login (Sec. IV-C): PR' (= PR_V) held in memory for the session."""

    id_v: bytes
    pr_v: int
    pu_v: EccPoint
    pu_v_enc: EncPoint | None = _cache(default_none=True)  # D13: taken over from the OBU state

    def __post_init__(self) -> None:
        _fill_enc(self, "pu_v_enc", self.pu_v)


# --- Messages ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Msg1:
    """MSG1 = ⟨Y, M_A, M_C, M_D, SIGN_V, PU_V, T1⟩ (Sec. IV-D Step-1)."""

    y: EccPoint
    m_a: bytes
    m_c: bytes
    m_d: bytes
    sign_v: int
    pu_v: EccPoint
    t1: int


@dataclass(frozen=True)
class Msg2:
    """MSG2 = ⟨M_E, M_F, SIGN_R, PU_R, T2⟩ (Sec. IV-D Step-4)."""

    m_e: bytes
    m_f: bytes
    sign_r: int
    pu_r: EccPoint
    t2: int


# --- Per-handshake state -----------------------------------------------------------------------


@dataclass(frozen=True)
class VehicleAuthState:
    """Vehicle state carried from Step-1 to Step-5.

    ``pu_r_expected`` is the PU_R taken from the beacon / static list (DECISIONS.md D3).
    """

    id_v: bytes
    pu_r_expected: EccPoint
    x: EccPoint
    tid: bytes
    t1: int
    pu_r_enc: EncPoint  # D13: encodings of pu_r_expected
    x_enc: EncPoint  # D13: encodings of X, computed once in Step-1


@dataclass(frozen=True)
class RSUAuthState:
    """RSU state carried from Step-2 to Step-4 (``tid_p`` is set by Step-3)."""

    id_v: bytes
    pu_v: EccPoint
    x_p: EccPoint
    t1: int
    pu_v_enc: EncPoint  # D13: encodings of the stored PU_V (== MSG1's PU_V, checked in Step-2)
    x_p_enc: EncPoint  # D13: encodings of X', computed once in Step-2
    tid_p: bytes = b""
