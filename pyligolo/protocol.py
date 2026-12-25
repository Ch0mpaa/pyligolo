"""protocol.py — ligolo-ng v0.9.3 envelope + packet layer.

Each envelope on the wire is two consecutive msgpack values:
    1. uint8 payload type
    2. the payload struct (shamaton/msgpack encodes Go structs as *positional
       arrays*, not maps — so we pack/unpack as lists in exact field order).

Packet-type constants and struct field orderings mirror upstream
``pkg/protocol/packets.go`` at tag v0.9.3.
"""
from __future__ import annotations

import msgpack  # pypi msgpack >= 1.0

# ---- message type ids (match upstream iota order) --------------------------
MSG_INFO_REQ = 0
MSG_INFO_REPLY = 1
MSG_CONNECT_REQ = 2
MSG_CONNECT_RESP = 3
MSG_HOSTPING_REQ = 4
MSG_HOSTPING_RESP = 5
MSG_LISTENER_REQ = 6
MSG_LISTENER_RESP = 7
MSG_LISTENER_BIND_REQ = 8
MSG_LISTENER_BIND_RESP = 9
MSG_LISTENER_SOCK_REQ = 10
MSG_LISTENER_SOCK_RESP = 11
MSG_LISTENER_CLOSE_REQ = 12
MSG_LISTENER_CLOSE_RESP = 13
MSG_AGENT_KILL = 14
MSG_LISTENER_SOCK_READY = 15

# transport / network kinds
TRANSPORT_TCP = 0
TRANSPORT_UDP = 1
NETWORK_V4 = 0
NETWORK_V6 = 1


class Stream:
    """Minimal duck-typed interface the envelope helpers need from a stream."""

    def recv(self, n: int) -> bytes: ...  # pragma: no cover
    def sendall(self, data: bytes) -> None: ...  # pragma: no cover


def read_envelope(stream: Stream, unpacker: msgpack.Unpacker | None = None):
    """Read one envelope (type uint8, payload dict). Returns (None, None) at EOF.

    Payload comes back as a dict keyed by the Go struct field names
    (shamaton/msgpack default = map mode with capitalised-field keys).
    """
    up = unpacker if unpacker is not None else msgpack.Unpacker(raw=False, use_list=True, strict_map_key=False)
    values: list = []
    while len(values) < 2:
        try:
            values.append(next(up))
            continue
        except StopIteration:
            pass
        chunk = stream.recv(4096)
        if not chunk:
            return (None, None) if not values else (values[0], None)
        up.feed(chunk)
    return values[0], values[1]


def write_envelope(stream: Stream, msg_type: int, payload: dict | None) -> None:
    """Send ``msgpack(type uint8)`` then ``msgpack(payload as MAP)``.

    shamaton/msgpack encodes Go structs as msgpack maps keyed by the exported
    field name (e.g. ``Name``, ``Interfaces``, ``SessionID``). Pass a plain dict
    with those exact keys. ``None`` sends an empty map.
    """
    if payload is None:
        payload = {}
    buf = msgpack.packb(msg_type, use_bin_type=True) + msgpack.packb(
        payload, use_bin_type=True
    )
    stream.sendall(buf)


# ---- packet field orderings (verbatim from upstream packets.go) -----------
# InfoReplyPacket{Name string, Interfaces []NetInterface, SessionID string}
# NetInterface{Index int, MTU int, Name string, HardwareAddr []byte, Flags uint, Addresses []string}
# ConnectRequestPacket{Net uint8, Transport uint8, Address string, Port uint16, FramedUDP bool}
# ConnectResponsePacket{Established bool, Reset bool, FramedUDP bool}
# HostPingRequestPacket{Address string}
# HostPingResponsePacket{Alive bool}
