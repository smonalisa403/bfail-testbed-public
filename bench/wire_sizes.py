"""E6 — wire sizes of the real frames (docs/METHODOLOGY.md).

K real handshakes (vehicle client ↔ RSU-A over TCP) and K heartbeats.
Recorded from the actual bytes:
- ``frames.csv``: per frame and side, frame length, 3-byte header, application payload length.
  Vehicle side from the client's sent/received frame lengths; RSU side from the server's.
- ``fields.csv``: per-field byte lengths of one real MSG1 and MSG2 body (the bytes the RSU received
  and sent), re-encoded field by field with the same encoders as ``bfail.messages``; the
  concatenation is checked to equal the transmitted body byte for byte.
- ``ip_tcp_overhead.csv``: on-the-wire size per message COMPUTED (not captured) as
  frame + IPv4 header 20 B + TCP header 20 B + TCP timestamp option 12 B, one segment per message
  (every frame < MSS). Link-layer (Ethernet / 802.11) headers excluded. tcpdump capture is
  deferred to Phase 2.

Default: RSU-A runs in this process on 127.0.0.1, port 0. ``--host/--port`` targets a running
RSU-A instead (Phase 2); then only vehicle-side frame lengths are available.

Usage:  python bench/wire_sizes.py [-k 10] [--host H --port P]
"""

from __future__ import annotations

import argparse
import asyncio
import statistics
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import _harness  # noqa: E402
import sysinfo  # noqa: E402

from bfail import messages  # noqa: E402
from bfail.config import DEFAULT_STATE_DIR, Config, load_config  # noqa: E402
from bfail.encoding import enc_scalar, enc_ts, point_to_wire  # noqa: E402
from net.records import write_csv  # noqa: E402
from net.rsu_server import RSUServer  # noqa: E402
from net.vehicle_client import VehicleClient  # noqa: E402

IPV4_HDR = 20
TCP_HDR = 20
TCP_TS_OPT = 12

TESTBED_NOTES = [
    "Frame and payload sizes are measured from the transmitted bytes.",
    "IP/TCP sizes are COMPUTED (IPv4 20 B + TCP 20 B + TCP timestamp option 12 B, one segment per "
    "message), not captured; link-layer headers excluded; tcpdump capture deferred to Phase 2.",
    "Frame header (type 1 B + length 2 B) and ERROR frames are testbed framing; heartbeat is a "
    "1-byte testbed addition.",
    "TESTBED: local credential store replaces the Hyperledger Fabric lookup.",
]


class CapturingRSU(RSUServer):
    """RSUServer that also keeps the raw MSG1 bodies it received and the frames it sent."""

    def __init__(self, *a: Any, **kw: Any) -> None:
        super().__init__(*a, **kw)
        self.rx_bodies: list[bytes] = []
        self.tx_frames: list[bytes] = []

    def process(self, msg_type: int, body: bytes, rx_len: int, **kw: Any) -> bytes:
        reply = super().process(msg_type, body, rx_len, **kw)
        self.rx_bodies.append(bytes(body))
        self.tx_frames.append(bytes(reply))
        return reply


def msg1_fields(body: bytes) -> list[tuple[str, bytes]]:
    m = messages.decode_msg1(body)
    return [
        ("Y", point_to_wire(m.y)),
        ("M_A", m.m_a),
        ("M_C", m.m_c),
        ("M_D", m.m_d),
        ("SIGN_V", enc_scalar(m.sign_v)),
        ("PU_V", point_to_wire(m.pu_v)),
        ("T1", enc_ts(m.t1)),
    ]


def msg2_fields(body: bytes) -> list[tuple[str, bytes]]:
    m = messages.decode_msg2(body)
    return [
        ("M_E", m.m_e),
        ("M_F", m.m_f),
        ("SIGN_R", enc_scalar(m.sign_r)),
        ("PU_R", point_to_wire(m.pu_r)),
        ("T2", enc_ts(m.t2)),
    ]


async def heartbeat_lengths(host: str, port: int, k: int) -> list[tuple[int, int]]:
    reader, writer = await asyncio.open_connection(host, port)
    out = []
    try:
        for _ in range(k):
            sent = bytes([messages.HEARTBEAT])
            writer.write(sent)
            await writer.drain()
            echo = await reader.readexactly(1)
            out.append((len(sent), len(echo)))
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionError:
            pass
    return out


async def collect(args: argparse.Namespace, cfg: Config) -> dict[str, Any]:
    server: CapturingRSU | None = None
    if args.host is None:
        server = CapturingRSU(cfg, "A", args.state)
        await server.start("127.0.0.1", 0)
        host, port = server.host, server.port
    else:
        host, port = args.host, int(args.port or cfg.rsu("A").port)
    try:
        client = VehicleClient(cfg, args.vehicle, args.state)
        client.login()
        recs = [(await client.handshake("A", host, port))[1] for _ in range(args.k)]
        hbs = await heartbeat_lengths(host, port, args.k)
    finally:
        if server is not None:
            await server.close()
    return {"host": host, "port": port, "client": recs, "hb": hbs, "server": server}


def frame_row(side: str, direction: str, typ: str, frame_len: int, header: int) -> dict[str, Any]:
    return {
        "side": side,
        "direction": direction,
        "type": typ,
        "frame_len": frame_len,
        "header_len": header,
        "payload_len": frame_len - header,
    }


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--config", default=None, help="default: config/testbed.yaml")
    ap.add_argument("--state", default=str(DEFAULT_STATE_DIR))
    ap.add_argument("-k", type=int, default=10, help="handshakes and heartbeats")
    ap.add_argument("--vehicle", type=int, default=0)
    ap.add_argument("--host", default=None, help="running RSU-A host (default: in-process RSU)")
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--out", default=None, help="output folder (default results/raw/...)")
    args = ap.parse_args(argv)

    cfg = load_config(args.config)
    out = _harness.out_dir("wire_sizes", args.out)
    meta = sysinfo.Meta(
        "E6 wire sizes",
        cfg,
        {
            "handshakes": args.k,
            "heartbeats": args.k,
            "rsu": "in-process 127.0.0.1" if args.host is None else f"{args.host}:{args.port}",
            "ip_tcp_model_bytes": {"ipv4": IPV4_HDR, "tcp": TCP_HDR, "tcp_ts_option": TCP_TS_OPT},
        },
        TESTBED_NOTES,
        out,
    )
    before = sysinfo.snapshot()
    res = asyncio.run(collect(args, cfg))
    H = messages.HEADER_LEN

    frames: list[dict[str, Any]] = []
    for rec in res["client"]:
        frames.append(frame_row("vehicle", "sent", "MSG1", rec["tx_bytes"], H))
        frames.append(frame_row("vehicle", "received", "MSG2", rec["rx_bytes"], H))
    for sent, echo in res["hb"]:
        frames.append(frame_row("vehicle", "sent", "HEARTBEAT", sent, 0))
        frames.append(frame_row("vehicle", "received", "HEARTBEAT", echo, 0))
    server: CapturingRSU | None = res["server"]
    fields: list[dict[str, Any]] = []
    if server is not None:
        for r in server.records:
            frames.append(frame_row("rsu", "received", "MSG1", r["rx_bytes"], H))
            frames.append(frame_row("rsu", "sent", "MSG2", r["tx_bytes"], H))
        body1 = server.rx_bodies[0]
        typ2, body2 = messages.parse_frame(server.tx_frames[0])
        if typ2 != messages.MSG2:
            raise RuntimeError("first RSU reply is not MSG2")
        for name, body, parts in (("MSG1", body1, msg1_fields(body1)),
                                  ("MSG2", body2, msg2_fields(body2))):  # fmt: skip
            if b"".join(p for _, p in parts) != body:
                raise AssertionError(f"{name}: re-encoded fields differ from transmitted body")
            fields += [{"message": name, "field": f, "bytes": len(p)} for f, p in parts]
            fields.append({"message": name, "field": "TOTAL payload", "bytes": len(body)})
    # every K repetition must give identical sizes
    sizes: dict[tuple[str, str, str], set[int]] = {}
    for fr in frames:
        sizes.setdefault((fr["side"], fr["direction"], fr["type"]), set()).add(fr["frame_len"])
    varying = {k: sorted(v) for k, v in sizes.items() if len(v) != 1}
    if varying:
        raise AssertionError(f"frame sizes vary across repetitions: {varying}")

    overhead = []
    for typ in ("MSG1", "MSG2", "HEARTBEAT"):
        fl = next(fr["frame_len"] for fr in frames if fr["type"] == typ)
        overhead.append({
            "message": typ,
            "frame_len": fl,
            "ipv4_hdr": IPV4_HDR,
            "tcp_hdr": TCP_HDR,
            "tcp_options": TCP_TS_OPT,
            "ip_packet_len_computed": fl + IPV4_HDR + TCP_HDR + TCP_TS_OPT,
            "note": "computed, not captured",
        })  # fmt: skip

    write_csv(out / "frames.csv", frames)
    if fields:
        write_csv(out / "fields.csv", fields)
    write_csv(out / "ip_tcp_overhead.csv", overhead)
    meta.add_run(1, before, sysinfo.snapshot(), files=["frames.csv", "fields.csv",
                                                       "ip_tcp_overhead.csv"])  # fmt: skip
    meta.finish()

    print("Console summary (orientation only — paper numbers come from analysis/):")
    for typ in ("MSG1", "MSG2", "HEARTBEAT"):
        fl = statistics.median(fr["frame_len"] for fr in frames if fr["type"] == typ)
        pl = statistics.median(fr["payload_len"] for fr in frames if fr["type"] == typ)
        print(f"  {typ:9s} payload {pl:5.0f} B  frame {fl:5.0f} B")
    if fields:
        print("  fields: " + ", ".join(f"{f['message']}.{f['field']}={f['bytes']}" for f in fields))
    print(f"wrote frames.csv, fields.csv, ip_tcp_overhead.csv, meta.json to {out}")
    for n in TESTBED_NOTES:
        print(n)


if __name__ == "__main__":
    main()
