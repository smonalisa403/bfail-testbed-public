"""Wire format for MSG1 / MSG2 / ERROR over TCP (docs/PROTOCOL_SPEC.md, "Wire format").

Frame = 1-byte type ‖ 2-byte big-endian body length ‖ body.
Body  = concatenation of the fixed encodings in message order:

  MSG1 = Y(33) ‖ M_A(20) ‖ M_C(32) ‖ M_D(32) ‖ SIGN_V(32) ‖ PU_V(33) ‖ T1(4)  = 186 B  (frame 189 B)
  MSG2 = M_E(32) ‖ M_F(32) ‖ SIGN_R(32) ‖ PU_R(33) ‖ T2(4)                   = 133 B  (frame 136 B)

Points travel SEC1-compressed; every received point is decoded with ``ec.decode_point``
(on-curve check, infinity rejected). SIGN values are decoded without a range check; the protocol
functions check the range.

ERROR (testbed addition) carries the ASCII class name of the exception that stopped the handshake.
"""

from __future__ import annotations

import asyncio

from . import ec, params
from .encoding import dec_scalar, dec_ts, enc_scalar, enc_ts, point_to_wire
from .entities import Msg1, Msg2
from .errors import FramingError

MSG1 = 0x01
MSG2 = 0x02
ERROR = 0x7F
TYPES = frozenset({MSG1, MSG2, ERROR})

# TESTBED-ONLY control bytes (failover testbed additions, not part of the paper's protocol).
# They travel as a single raw byte, without the 3-byte frame header, and are not in ``TYPES``.
HEARTBEAT = 0x10  # vehicle -> serving RSU every hb_interval_ms; RSU echoes the same byte
CTRL_KILL = 0x7E  # vehicle -> RSU-A: terminate now (E3 / D6); honoured only with --allow-kill
CONTROL_BYTES = frozenset({HEARTBEAT, CTRL_KILL})

HEADER_LEN = 3
MSG1_BODY_LEN = 186
MSG2_BODY_LEN = 133
MSG1_FRAME_LEN = HEADER_LEN + MSG1_BODY_LEN  # 189
MSG2_FRAME_LEN = HEADER_LEN + MSG2_BODY_LEN  # 136
MAX_ERROR_LEN = 64

_P = params.WIRE_POINT_LEN
_H = params.HASH_LEN
_S = params.SCALAR_LEN
_I = params.ID_LEN
_T = params.TS_LEN


# --- framing ----------------------------------------------------------------------------------


def frame(msg_type: int, body: bytes) -> bytes:
    """type(1) ‖ len(2, big-endian) ‖ body."""
    if msg_type not in TYPES:
        raise FramingError(f"unknown message type 0x{msg_type:02x}")
    if len(body) > 0xFFFF:
        raise FramingError("body longer than 65535 bytes")
    return bytes([msg_type]) + len(body).to_bytes(2, "big") + body


def parse_frame(data: bytes) -> tuple[int, bytes]:
    """Split one complete frame into (type, body); the length field must match exactly."""
    if len(data) < HEADER_LEN:
        raise FramingError("frame shorter than header")
    msg_type, length = data[0], int.from_bytes(data[1:3], "big")
    if msg_type not in TYPES:
        raise FramingError(f"unknown message type 0x{msg_type:02x}")
    if len(data) != HEADER_LEN + length:
        raise FramingError(f"frame length {len(data)} != header {HEADER_LEN} + {length}")
    return msg_type, data[HEADER_LEN:]


async def read_frame(reader: asyncio.StreamReader) -> tuple[int, bytes, int]:
    """Read one frame from a stream. Returns (type, body, raw frame length in bytes).

    Raises ``asyncio.IncompleteReadError`` if the peer closes the connection.
    """
    first = await reader.readexactly(1)
    return await read_frame_rest(reader, first[0])


async def read_frame_rest(reader: asyncio.StreamReader, msg_type: int) -> tuple[int, bytes, int]:
    """Read the rest of a frame whose type byte ``msg_type`` was already consumed.

    Returns (type, body, raw frame length in bytes, including the type byte).
    """
    if msg_type not in TYPES:
        raise FramingError(f"unknown message type 0x{msg_type:02x}")
    length = int.from_bytes(await reader.readexactly(HEADER_LEN - 1), "big")
    body = await reader.readexactly(length)
    return msg_type, body, HEADER_LEN + length


# --- MSG1 -------------------------------------------------------------------------------------


def encode_msg1(m: Msg1) -> bytes:
    """MSG1 body (Sec. IV-D Step-1): Y ‖ M_A ‖ M_C ‖ M_D ‖ SIGN_V ‖ PU_V ‖ T1."""
    body = b"".join(
        (
            point_to_wire(m.y),
            m.m_a,
            m.m_c,
            m.m_d,
            enc_scalar(m.sign_v),
            point_to_wire(m.pu_v),
            enc_ts(m.t1),
        )
    )
    assert len(body) == MSG1_BODY_LEN, f"MSG1 body is {len(body)} B, expected {MSG1_BODY_LEN}"
    return body


def decode_msg1(body: bytes) -> Msg1:
    """Parse a MSG1 body; every point is validated with ``ec.decode_point``."""
    if len(body) != MSG1_BODY_LEN:
        raise FramingError(f"MSG1 body must be {MSG1_BODY_LEN} B, got {len(body)}")
    o = 0
    y = ec.decode_point(body[o : o + _P])
    o += _P
    m_a = body[o : o + _I]
    o += _I
    m_c = body[o : o + _H]
    o += _H
    m_d = body[o : o + _H]
    o += _H
    sign_v = dec_scalar(body[o : o + _S])
    o += _S
    pu_v = ec.decode_point(body[o : o + _P])
    o += _P
    t1 = dec_ts(body[o : o + _T])
    return Msg1(y=y, m_a=m_a, m_c=m_c, m_d=m_d, sign_v=sign_v, pu_v=pu_v, t1=t1)


# --- MSG2 -------------------------------------------------------------------------------------


def encode_msg2(m: Msg2) -> bytes:
    """MSG2 body (Sec. IV-D Step-4): M_E ‖ M_F ‖ SIGN_R ‖ PU_R ‖ T2."""
    body = b"".join((m.m_e, m.m_f, enc_scalar(m.sign_r), point_to_wire(m.pu_r), enc_ts(m.t2)))
    assert len(body) == MSG2_BODY_LEN, f"MSG2 body is {len(body)} B, expected {MSG2_BODY_LEN}"
    return body


def decode_msg2(body: bytes) -> Msg2:
    """Parse a MSG2 body; PU_R is validated with ``ec.decode_point``."""
    if len(body) != MSG2_BODY_LEN:
        raise FramingError(f"MSG2 body must be {MSG2_BODY_LEN} B, got {len(body)}")
    o = 0
    m_e = body[o : o + _H]
    o += _H
    m_f = body[o : o + _H]
    o += _H
    sign_r = dec_scalar(body[o : o + _S])
    o += _S
    pu_r = ec.decode_point(body[o : o + _P])
    o += _P
    t2 = dec_ts(body[o : o + _T])
    return Msg2(m_e=m_e, m_f=m_f, sign_r=sign_r, pu_r=pu_r, t2=t2)


# --- ERROR ------------------------------------------------------------------------------------


def encode_error(exc_name: str) -> bytes:
    """ERROR body: ASCII exception class name (testbed addition)."""
    raw = exc_name.encode("ascii", "replace")[:MAX_ERROR_LEN]
    return raw


def decode_error(body: bytes) -> str:
    if len(body) > MAX_ERROR_LEN:
        raise FramingError("ERROR body too long")
    return body.decode("ascii", "replace")
