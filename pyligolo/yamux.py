"""yamux.py — minimal hashicorp/yamux v0.1.0 server-side subset.

Enough to run as the *agent* side of a ligolo-ng session: the proxy is the yamux
client (opens streams), we accept them, handle one Envelope per stream, and
relay. Implements DATA / WINDOW_UPDATE / PING / GOAWAY and SYN/ACK/FIN/RST flags.
Spec: https://github.com/hashicorp/yamux/blob/master/spec.md
"""
from __future__ import annotations

import socket
import struct
import threading
from collections import deque

YAMUX_VERSION = 0
TYPE_DATA, TYPE_WINDOW_UPDATE, TYPE_PING, TYPE_GOAWAY = 0, 1, 2, 3
FLAG_SYN, FLAG_ACK, FLAG_FIN, FLAG_RST = 1, 2, 4, 8

# ligolo-ng pins MaxStreamWindowSize to 16 MiB; we advertise the same.
INITIAL_WINDOW = 256 * 1024
MAX_WINDOW = 16 * 1024 * 1024
_HDR = struct.Struct(">BBHII")


class StreamClosed(OSError):
    pass


class YamuxStream:
    """One yamux stream. recv/sendall/close with thread-safe window accounting."""

    __slots__ = (
        "session", "stream_id", "_recv_buf", "_recv_cond", "_recv_consumed",
        "_send_window", "_send_cond", "_closed", "_remote_fin", "_needs_ack",
    )

    def __init__(self, session: "YamuxSession", stream_id: int) -> None:
        self.session = session
        self.stream_id = stream_id
        self._recv_buf: deque[bytes] = deque()
        self._recv_cond = threading.Condition()
        self._recv_consumed = 0
        self._send_window = INITIAL_WINDOW
        self._send_cond = threading.Condition()
        self._closed = False
        self._remote_fin = False
        self._needs_ack = True  # proxy opened with SYN; our first frame carries ACK

    def recv(self, n: int) -> bytes:
        with self._recv_cond:
            while not self._recv_buf and not self._remote_fin and not self._closed:
                self._recv_cond.wait()
            if not self._recv_buf:
                return b""
            chunk = self._recv_buf.popleft()
            if len(chunk) > n:
                self._recv_buf.appendleft(chunk[n:])
                chunk = chunk[:n]
        self._recv_consumed += len(chunk)
        if self._recv_consumed >= MAX_WINDOW // 4:
            try:
                self.session._send_frame(TYPE_WINDOW_UPDATE, 0, self.stream_id, self._recv_consumed)
            except OSError:
                pass
            self._recv_consumed = 0
        return chunk

    def sendall(self, data: bytes) -> None:
        mv = memoryview(data)
        off = 0
        while off < len(mv):
            with self._send_cond:
                while self._send_window == 0 and not self._closed:
                    self._send_cond.wait()
                if self._closed:
                    raise StreamClosed("stream closed")
                take = min(len(mv) - off, self._send_window, 262144)
                self._send_window -= take
            flags = FLAG_ACK if self._needs_ack else 0
            self._needs_ack = False
            self.session._send_frame(TYPE_DATA, flags, self.stream_id, take, bytes(mv[off:off + take]))
            off += take

    def close(self) -> None:
        if self._closed:
            return
        flags = FLAG_FIN | (FLAG_ACK if self._needs_ack else 0)
        self._needs_ack = False
        try:
            self.session._send_frame(TYPE_DATA, flags, self.stream_id, 0)
        except OSError:
            pass
        self._closed = True
        with self._recv_cond:
            self._recv_cond.notify_all()
        with self._send_cond:
            self._send_cond.notify_all()

    # -- called by session reader ------------------------------------------
    def _feed(self, data: bytes) -> None:
        with self._recv_cond:
            if data:
                self._recv_buf.append(data)
            self._recv_cond.notify_all()

    def _feed_window(self, delta: int) -> None:
        with self._send_cond:
            self._send_window += delta
            self._send_cond.notify_all()

    def _mark_remote_fin(self) -> None:
        with self._recv_cond:
            self._remote_fin = True
            self._recv_cond.notify_all()

    def _reset(self) -> None:
        self._closed = True
        with self._recv_cond:
            self._remote_fin = True
            self._recv_cond.notify_all()
        with self._send_cond:
            self._send_cond.notify_all()


class YamuxSession:
    """Server-side yamux session over a connected (TLS) socket."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self._send_lock = threading.Lock()
        self._streams: dict[int, YamuxStream] = {}
        self._streams_lock = threading.Lock()
        self._accept_q: deque[YamuxStream] = deque()
        self._accept_cond = threading.Condition()
        self._closed = False
        self._reader = threading.Thread(target=self._read_loop, name="yamux-reader", daemon=True)
        self._reader.start()

    # -- public ------------------------------------------------------------
    def accept(self) -> YamuxStream:
        with self._accept_cond:
            while not self._accept_q and not self._closed:
                self._accept_cond.wait()
            if self._closed and not self._accept_q:
                raise OSError("session closed")
            return self._accept_q.popleft()

    def close(self) -> None:
        self._closed = True
        try:
            self._send_frame(TYPE_GOAWAY, 0, 0, 0)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
        with self._accept_cond:
            self._accept_cond.notify_all()
        with self._streams_lock:
            for s in self._streams.values():
                s._reset()
            self._streams.clear()

    # -- wire --------------------------------------------------------------
    def _send_frame(self, type_: int, flags: int, stream_id: int, length: int, data: bytes = b"") -> None:
        if self._closed:
            raise OSError("session closed")
        header = _HDR.pack(YAMUX_VERSION, type_, flags, stream_id, length)
        with self._send_lock:
            self.sock.sendall(header + data)

    def _recv_exact(self, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise OSError("session closed")
            out.extend(chunk)
        return bytes(out)

    def _read_loop(self) -> None:
        try:
            while not self._closed:
                hdr = self._recv_exact(12)
                _ver, type_, flags, sid, length = _HDR.unpack(hdr)
                if type_ == TYPE_DATA:
                    payload = self._recv_exact(length) if length else b""
                    if flags & FLAG_SYN:
                        stream = YamuxStream(self, sid)
                        with self._streams_lock:
                            self._streams[sid] = stream
                        with self._accept_cond:
                            self._accept_q.append(stream)
                            self._accept_cond.notify()
                    with self._streams_lock:
                        stream = self._streams.get(sid)
                    if stream:
                        if payload:
                            stream._feed(payload)
                        if flags & FLAG_FIN:
                            stream._mark_remote_fin()
                        if flags & FLAG_RST:
                            stream._reset()
                            with self._streams_lock:
                                self._streams.pop(sid, None)
                elif type_ == TYPE_WINDOW_UPDATE:
                    # Streams can also be opened by WINDOW_UPDATE+SYN (length 0)
                    # — hashicorp/yamux does this for an initial window ad.
                    if flags & FLAG_SYN:
                        stream = YamuxStream(self, sid)
                        with self._streams_lock:
                            self._streams[sid] = stream
                        with self._accept_cond:
                            self._accept_q.append(stream)
                            self._accept_cond.notify()
                    with self._streams_lock:
                        stream = self._streams.get(sid)
                    if stream:
                        if length:
                            stream._feed_window(length)
                        if flags & FLAG_FIN:
                            stream._mark_remote_fin()
                        if flags & FLAG_RST:
                            stream._reset()
                            with self._streams_lock:
                                self._streams.pop(sid, None)
                elif type_ == TYPE_PING:
                    # PING+SYN = opaque ping, reply with PING+ACK echoing length
                    if flags & FLAG_SYN:
                        try:
                            self._send_frame(TYPE_PING, FLAG_ACK, 0, length)
                        except OSError:
                            break
                    # PING+ACK = response to our ping; we don't send pings, ignore
                elif type_ == TYPE_GOAWAY:
                    break
                # unknown type → ignore per spec tolerance
        except OSError:
            pass
        finally:
            self._closed = True
            with self._accept_cond:
                self._accept_cond.notify_all()
            with self._streams_lock:
                for s in self._streams.values():
                    s._reset()
                self._streams.clear()
