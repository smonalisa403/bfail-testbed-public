"""Registration, OBU login and failover authentication (Sec. IV), happy path.

Seeded ``random.Random`` is used here for reproducibility only; production callers (net/, bench/)
must use a cryptographic RNG (see the protocol.py module docstring).

Operation counts are an internal correctness check (DECISIONS.md), never a paper output.
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass

import pytest
from Crypto.PublicKey import ECC
from Crypto.PublicKey.ECC import EccPoint

from bfail import params, protocol
from bfail.encoding import enc_ts, id_from_name, ser
from bfail.entities import OBUState, RAState, RSUState, VehicleRecord
from bfail.errors import LoginFailed
from bfail.instrument import OpCounts, counting

N_RUNS = 100
DELTA_T = 2
T0 = 1_795_000_000  # fixed base timestamp for reproducible tests
PIN = "4821"

G: EccPoint = ECC.construct(curve=params.CURVE_NAME, d=1).pointQ


@dataclass
class World:
    ra: RAState
    rsu: RSUState
    obu: OBUState
    id_v: bytes
    store: dict[bytes, VehicleRecord]


def rand_scalar(rng: random.Random) -> int:
    return rng.randrange(1, params.q)


def make_world(rng: random.Random) -> World:
    ra = protocol.ra_init(rand_scalar(rng))
    rsu, _ = protocol.register_rsu(ra, id_from_name("RSU-B"), rand_scalar(rng), T0)
    id_v = rng.randbytes(params.ID_LEN)
    obu, record = protocol.register_vehicle(
        ra, id_v, rand_scalar(rng), PIN, rng.randbytes(params.R1_LEN)
    )
    return World(ra=ra, rsu=rsu, obu=obu, id_v=id_v, store={id_v: record})


def h_q_ref(data: bytes) -> int:
    """Independent H_q (hashlib) for the explicit signature-equation checks."""
    return int.from_bytes(hashlib.sha256(data).digest(), "big") % params.q


@pytest.fixture
def world() -> World:
    return make_world(random.Random(20261120))


# --- happy path -----------------------------------------------------------------------------------


def test_happy_path_100_runs() -> None:
    rng = random.Random(20261121)
    w = make_world(rng)
    sess = protocol.obu_login(w.obu, w.id_v, PIN)
    for i in range(N_RUNS):
        r_j, s_i = rand_scalar(rng), rand_scalar(rng)
        t1 = T0 + 10 * i
        t2 = t1 + 1

        msg1, vst = protocol.vehicle_step1(sess, w.rsu.pu_r, r_j, t1)
        rst = protocol.rsu_step2(w.rsu, msg1, t1 + 1, DELTA_T, w.store)
        rst = protocol.rsu_step3(w.rsu, msg1, rst)
        msg2, sk = protocol.rsu_step4(w.rsu, rst, s_i, t2)
        sk_p = protocol.vehicle_step5(vst, msg2, t2 + 1, DELTA_T)

        assert sk_p == sk
        assert rst.id_v == w.id_v

        # Explicit check of SIGN_V·G == h1·Y + PU_V (independent hash, raw EccPoint ops).
        h1 = h_q_ref(msg1.m_d + vst.tid + enc_ts(t1))
        assert G * msg1.sign_v == msg1.y * h1 + msg1.pu_v
        # Explicit check of SIGN_R·G == h2·Z + PU_R.
        z = G * s_i
        h2 = h_q_ref(msg2.m_f + sk + msg2.m_e + enc_ts(t2))
        assert G * msg2.sign_r == z * h2 + msg2.pu_r


def test_registration_signatures_verify(world: World) -> None:
    rec = world.store[world.id_v]
    protocol.verify_ra_sig(world.ra.pu_ra, world.id_v + ser(rec.pu_v), rec.sigma_v)
    protocol.verify_ra_sig(world.ra.pu_ra, world.rsu.pid_r + world.rsu.c_r, world.rsu.sigma_r)
    # TESTBED ASSUMPTION (D4): OBU holds PU_V and σ_V.
    assert world.obu.pu_v == rec.pu_v and world.obu.sigma_v == rec.sigma_v


def test_login_wrong_pin(world: World) -> None:
    with pytest.raises(LoginFailed):
        protocol.obu_login(world.obu, world.id_v, "0000")


# --- operation counts (internal check) ------------------------------------------------------------


def _counts(c: OpCounts) -> tuple[int, int, int, int]:
    return (c.Th, c.Tecm_fixed, c.Tecm_var, c.Teca)


def _run_counted(w: World, rng: random.Random) -> tuple[OpCounts, OpCounts, OpCounts]:
    with counting() as login:
        sess = protocol.obu_login(w.obu, w.id_v, PIN)
    with counting() as v1:
        msg1, vst = protocol.vehicle_step1(sess, w.rsu.pu_r, rand_scalar(rng), T0)
    with counting() as rsu:
        rst = protocol.rsu_step2(w.rsu, msg1, T0, DELTA_T, w.store)
        rst = protocol.rsu_step3(w.rsu, msg1, rst)
        msg2, sk = protocol.rsu_step4(w.rsu, rst, rand_scalar(rng), T0 + 1)
    with counting() as v5:
        sk_p = protocol.vehicle_step5(vst, msg2, T0 + 1, DELTA_T)
    assert sk_p == sk
    vehicle = OpCounts(
        Th=v1.Th + v5.Th,
        Tecm_fixed=v1.Tecm_fixed + v5.Tecm_fixed,
        Tecm_var=v1.Tecm_var + v5.Tecm_var,
        Teca=v1.Teca + v5.Teca,
    )
    return login, vehicle, rsu


def test_op_counts_vehicle(world: World) -> None:
    _, vehicle, _ = _run_counted(world, random.Random(1))
    assert _counts(vehicle) == (9, 3, 2, 1)
    assert vehicle.Tecm == 5


def test_op_counts_rsu(world: World) -> None:
    _, _, rsu = _run_counted(world, random.Random(2))
    assert _counts(rsu) == (8, 2, 2, 1)
    assert rsu.Tecm == 4


def test_op_counts_login(world: World) -> None:
    login, _, _ = _run_counted(world, random.Random(3))
    assert _counts(login) == (3, 0, 0, 0)
