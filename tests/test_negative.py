"""Negative paths of registration/login/failover (Sec. IV) and point decoding.

Every rejection must raise its *specific* exception from ``bfail.errors``.

Tampered M_E (vehicle Step-5): S' = M_E ⊕ H(ser(X)). If the tampered S' is still in [1, q-1],
Z' = S'·G is a different point, so M'_F ≠ M_F and **MFMismatch** is raised before the SIGN_R
equation is ever evaluated. **SignatureInvalid** is raised only when the tampered S' falls outside
[1, q-1] (range check, DECISIONS.md D7); the S' = 0 and S' = q cases force that on purpose.

Replay (DECISIONS.md D1): by default only a *stale* replay is rejected (TimestampError). A replay
within ΔT is accepted; the replay cache (ReplayDetected) is a later, off-by-default testbed
addition.

Seeded ``random.Random`` is used for reproducibility only (see the protocol.py module docstring).
"""

from __future__ import annotations

import random
from dataclasses import dataclass, replace

import pytest

from bfail import ec, params, protocol
from bfail.encoding import id_from_name, point_to_wire, ser
from bfail.entities import (
    Msg1,
    Msg2,
    OBUState,
    RSUAuthState,
    RSUState,
    VehicleAuthState,
    VehicleRecord,
)
from bfail.errors import (
    InvalidPoint,
    LoginFailed,
    MDMismatch,
    MFMismatch,
    RSUKeyMismatch,
    SignatureInvalid,
    TimestampError,
    UnknownVehicle,
)
from bfail.hashing import H

DELTA_T = 2
T0 = 1_795_000_000
T1 = T0
T2 = T0 + 1
PIN = "4821"
q = params.q


@dataclass
class Ctx:
    rsu: RSUState
    obu: OBUState
    id_v: bytes
    store: dict[bytes, VehicleRecord]
    msg1: Msg1
    vst: VehicleAuthState
    rst: RSUAuthState
    msg2: Msg2
    sk: bytes


def _scalar(rng: random.Random) -> int:
    return rng.randrange(1, q)


@pytest.fixture
def ctx() -> Ctx:
    rng = random.Random(20261120)
    ra = protocol.ra_init(_scalar(rng))
    rsu, _ = protocol.register_rsu(ra, id_from_name("RSU-B"), _scalar(rng), T0)
    id_v = rng.randbytes(params.ID_LEN)
    obu, record = protocol.register_vehicle(
        ra, id_v, _scalar(rng), PIN, rng.randbytes(params.R1_LEN)
    )
    store = {id_v: record}
    sess = protocol.obu_login(obu, id_v, PIN)
    msg1, vst = protocol.vehicle_step1(sess, rsu.pu_r, _scalar(rng), T1)
    rst = run_rsu(rsu, msg1, T1, store)
    msg2, sk = protocol.rsu_step4(rsu, rst, _scalar(rng), T2)
    return Ctx(rsu, obu, id_v, store, msg1, vst, rst, msg2, sk)


def run_rsu(
    rsu: RSUState, msg1: Msg1, now: int, store: dict[bytes, VehicleRecord]
) -> RSUAuthState:
    """RSU Steps 2+3."""
    rst = protocol.rsu_step2(rsu, msg1, now, DELTA_T, store)
    return protocol.rsu_step3(rsu, msg1, rst)


def flip(b: bytes) -> bytes:
    """Flip the least significant bit of the last byte."""
    return b[:-1] + bytes([b[-1] ^ 0x01])


def test_fixture_handshake_succeeds(ctx: Ctx) -> None:
    """Sanity: the untampered handshake completes, so each failure below is due to tampering."""
    assert protocol.vehicle_step5(ctx.vst, ctx.msg2, T2, DELTA_T) == ctx.sk


# --- login (Sec. IV-C) ----------------------------------------------------------------------------


@pytest.mark.parametrize("pin", ["0000", "4822", "48210", ""])
def test_wrong_pin(ctx: Ctx, pin: str) -> None:
    with pytest.raises(LoginFailed):
        protocol.obu_login(ctx.obu, ctx.id_v, pin)


# --- timestamps -----------------------------------------------------------------------------------


def test_stale_t1(ctx: Ctx) -> None:
    with pytest.raises(TimestampError):
        protocol.rsu_step2(ctx.rsu, ctx.msg1, T1 + DELTA_T + 1, DELTA_T, ctx.store)


def test_t1_at_delta_t_accepted(ctx: Ctx) -> None:
    """Boundary: now − T1 == ΔT is still fresh (check is ``>``, not ``≥``)."""
    rst = protocol.rsu_step2(ctx.rsu, ctx.msg1, T1 + DELTA_T, DELTA_T, ctx.store)
    assert rst.id_v == ctx.id_v


def test_stale_t2(ctx: Ctx) -> None:
    with pytest.raises(TimestampError):
        protocol.vehicle_step5(ctx.vst, ctx.msg2, T2 + DELTA_T + 1, DELTA_T)


# --- tampered MSG1 (RSU Steps 2–3) ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "exc"),
    [
        ("m_a", UnknownVehicle),  # ID' changes -> not in the store
        ("m_c", MDMismatch),  # TID' changes -> M'_D differs
        ("m_d", MDMismatch),
        ("sign_v", SignatureInvalid),  # in range, but the equation fails
    ],
)
def test_tampered_msg1(ctx: Ctx, field: str, exc: type[Exception]) -> None:
    value = getattr(ctx.msg1, field)
    tampered = (value + 1) % q if isinstance(value, int) else flip(value)
    with pytest.raises(exc):
        run_rsu(ctx.rsu, replace(ctx.msg1, **{field: tampered}), T1, ctx.store)


@pytest.mark.parametrize("sign_v", [0, q, q + 1, 2**256 - 1], ids=["0", "q", "q+1", "2^256-1"])
def test_sign_v_out_of_range(ctx: Ctx, sign_v: int) -> None:
    with pytest.raises(SignatureInvalid):
        run_rsu(ctx.rsu, replace(ctx.msg1, sign_v=sign_v), T1, ctx.store)


# --- tampered MSG2 (vehicle Step-5) ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("case", "exc"),
    [
        ("flip", MFMismatch),  # S' in range -> different Z' -> M'_F differs (checked first)
        ("s_zero", SignatureInvalid),  # S' = 0 -> range check
        ("s_q", SignatureInvalid),  # S' = q -> range check
    ],
)
def test_tampered_m_e(ctx: Ctx, case: str, exc: type[Exception]) -> None:
    hx = H(ser(ctx.vst.x))
    if case == "flip":
        m_e = flip(ctx.msg2.m_e)
    else:
        s = 0 if case == "s_zero" else q
        m_e = bytes(a ^ b for a, b in zip(s.to_bytes(32, "big"), hx))
    with pytest.raises(exc):
        protocol.vehicle_step5(ctx.vst, replace(ctx.msg2, m_e=m_e), T2, DELTA_T)


def test_tampered_m_f(ctx: Ctx) -> None:
    with pytest.raises(MFMismatch):
        protocol.vehicle_step5(ctx.vst, replace(ctx.msg2, m_f=flip(ctx.msg2.m_f)), T2, DELTA_T)


@pytest.mark.parametrize("delta", ["plus1", "zero", "q"])
def test_tampered_sign_r(ctx: Ctx, delta: str) -> None:
    sign_r = {"plus1": (ctx.msg2.sign_r + 1) % q, "zero": 0, "q": q}[delta]
    with pytest.raises(SignatureInvalid):
        protocol.vehicle_step5(ctx.vst, replace(ctx.msg2, sign_r=sign_r), T2, DELTA_T)


def test_msg2_different_pu_r(ctx: Ctx) -> None:
    """DECISIONS.md D3: PU_R in MSG2 must equal the beacon/static-list PU_R."""
    other = ec.mul_fixed(123456789)
    with pytest.raises(RSUKeyMismatch):
        protocol.vehicle_step5(ctx.vst, replace(ctx.msg2, pu_r=other), T2, DELTA_T)


# --- credential store lookup (DECISIONS.md D2) ----------------------------------------------------


@pytest.mark.parametrize("case", ["unknown_id", "store_pu_v_differs", "msg1_pu_v_differs"])
def test_unknown_vehicle(ctx: Ctx, case: str) -> None:
    other = ec.mul_fixed(987654321)
    msg1 = ctx.msg1
    store: dict[bytes, VehicleRecord] = dict(ctx.store)
    if case == "unknown_id":
        store = {}
    elif case == "store_pu_v_differs":
        store[ctx.id_v] = replace(store[ctx.id_v], pu_v=other)
    else:
        msg1 = replace(msg1, pu_v=other)
    with pytest.raises(UnknownVehicle):
        protocol.rsu_step2(ctx.rsu, msg1, T1, DELTA_T, store)


# --- invalid points (decode_point) ----------------------------------------------------------------


def _x_not_on_curve() -> int:
    """Smallest x for which x^3 + a x + b is a quadratic non-residue mod p."""
    x = 0
    while True:
        rhs = (x**3 + params.a * x + params.b) % params.p
        if rhs != 0 and pow(rhs, (params.p - 1) // 2, params.p) == params.p - 1:
            return x
        x += 1


@pytest.mark.parametrize(
    "case",
    ["prefix_00", "prefix_04", "prefix_05", "x_eq_p", "x_max", "not_on_curve"],
)
def test_invalid_point(ctx: Ctx, case: str) -> None:
    good = point_to_wire(ctx.msg1.y)
    assert ec.decode_point(good) == ctx.msg1.y
    bad = {
        "prefix_00": b"\x00" + good[1:],
        "prefix_04": b"\x04" + good[1:],
        "prefix_05": b"\x05" + good[1:],
        "x_eq_p": good[:1] + params.p.to_bytes(32, "big"),
        "x_max": good[:1] + b"\xff" * 32,
        "not_on_curve": good[:1] + _x_not_on_curve().to_bytes(32, "big"),
    }[case]
    with pytest.raises(InvalidPoint):
        ec.decode_point(bad)


# --- replay (DECISIONS.md D1) ---------------------------------------------------------------------


def test_replay_after_delta_t(ctx: Ctx) -> None:
    """A MSG1 replayed after ΔT is stale -> TimestampError."""
    with pytest.raises(TimestampError):
        run_rsu(ctx.rsu, ctx.msg1, T1 + DELTA_T + 1, ctx.store)


def test_replay_within_delta_t_accepted(ctx: Ctx) -> None:
    """Documents the D1 default: a MSG1 replayed within ΔT is ACCEPTED.

    The replay cache (ReplayDetected) is a later testbed addition, off by default.
    """
    rst = run_rsu(ctx.rsu, ctx.msg1, T1 + DELTA_T, ctx.store)
    assert rst.id_v == ctx.id_v
    msg2, _ = protocol.rsu_step4(ctx.rsu, rst, 42, T1 + DELTA_T)
    assert msg2.pu_r == ctx.rsu.pu_r
