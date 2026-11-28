"""Wire format (MSG1/MSG2/ERROR framing, sizes, point validation on decode)."""

from __future__ import annotations

import random

import pytest

from bfail import messages, params, protocol
from bfail.encoding import id_from_name, point_to_wire
from bfail.entities import Msg1, Msg2
from bfail.errors import FramingError, InvalidPoint

T0 = 1_795_000_000


@pytest.fixture(scope="module")
def msgs() -> tuple[Msg1, Msg2]:
    rng = random.Random(4)

    def s() -> int:
        return rng.randrange(1, params.q)

    ra = protocol.ra_init(s())
    rsu, _ = protocol.register_rsu(ra, id_from_name("RSU-A"), s(), T0)
    id_v = rng.randbytes(params.ID_LEN)
    obu, rec = protocol.register_vehicle(ra, id_v, s(), "1234", rng.randbytes(params.R1_LEN))
    sess = protocol.obu_login(obu, id_v, "1234")
    m1, _ = protocol.vehicle_step1(sess, rsu.pu_r, s(), T0)
    st = protocol.rsu_step2(rsu, m1, T0, 2, {id_v: rec})
    st = protocol.rsu_step3(rsu, m1, st)
    m2, _ = protocol.rsu_step4(rsu, st, s(), T0 + 1)
    return m1, m2


def _same_msg1(a: Msg1, b: Msg1) -> bool:
    return (point_to_wire(a.y), a.m_a, a.m_c, a.m_d, a.sign_v, point_to_wire(a.pu_v), a.t1) == (
        point_to_wire(b.y),
        b.m_a,
        b.m_c,
        b.m_d,
        b.sign_v,
        point_to_wire(b.pu_v),
        b.t1,
    )


def test_sizes() -> None:
    assert messages.MSG1_BODY_LEN == 33 + 20 + 32 + 32 + 32 + 33 + 4 == 186
    assert messages.MSG2_BODY_LEN == 32 + 32 + 32 + 33 + 4 == 133
    assert messages.MSG1_FRAME_LEN == 189 and messages.MSG2_FRAME_LEN == 136


def test_msg1_roundtrip(msgs: tuple[Msg1, Msg2]) -> None:
    m1, _ = msgs
    body = messages.encode_msg1(m1)
    fr = messages.frame(messages.MSG1, body)
    assert len(body) == 186 and len(fr) == 189
    assert fr[:3] == bytes([0x01, 0x00, 186])
    t, b = messages.parse_frame(fr)
    assert t == messages.MSG1 and _same_msg1(messages.decode_msg1(b), m1)


def test_msg2_roundtrip(msgs: tuple[Msg1, Msg2]) -> None:
    _, m2 = msgs
    body = messages.encode_msg2(m2)
    fr = messages.frame(messages.MSG2, body)
    assert len(body) == 133 and len(fr) == 136
    d = messages.decode_msg2(messages.parse_frame(fr)[1])
    assert (d.m_e, d.m_f, d.sign_r, d.t2) == (m2.m_e, m2.m_f, m2.sign_r, m2.t2)
    assert point_to_wire(d.pu_r) == point_to_wire(m2.pu_r)


def test_wrong_lengths_rejected(msgs: tuple[Msg1, Msg2]) -> None:
    m1, m2 = msgs
    b1, b2 = messages.encode_msg1(m1), messages.encode_msg2(m2)
    with pytest.raises(FramingError):
        messages.decode_msg1(b1[:-1])
    with pytest.raises(FramingError):
        messages.decode_msg2(b2 + b"\x00")
    with pytest.raises(FramingError):
        messages.parse_frame(messages.frame(messages.MSG1, b1)[:-1])
    with pytest.raises(FramingError):
        messages.parse_frame(b"\x55\x00\x00")
    with pytest.raises(FramingError):
        messages.frame(0x55, b"")


@pytest.mark.parametrize("offset", [0, 186 - 4 - 33])  # Y and PU_V
def test_bad_point_in_msg1_rejected(msgs: tuple[Msg1, Msg2], offset: int) -> None:
    body = bytearray(messages.encode_msg1(msgs[0]))
    body[offset] = 0x04  # invalid SEC1 compressed prefix
    with pytest.raises(InvalidPoint):
        messages.decode_msg1(bytes(body))


def test_bad_point_in_msg2_rejected(msgs: tuple[Msg1, Msg2]) -> None:
    body = bytearray(messages.encode_msg2(msgs[1]))
    body[96 + 1 : 96 + 33] = b"\xff" * 32  # x >= p
    with pytest.raises(InvalidPoint):
        messages.decode_msg2(bytes(body))


def test_error_roundtrip() -> None:
    fr = messages.frame(messages.ERROR, messages.encode_error("MDMismatch"))
    t, b = messages.parse_frame(fr)
    assert t == messages.ERROR and messages.decode_error(b) == "MDMismatch"
