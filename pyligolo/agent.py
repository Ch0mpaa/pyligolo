"""agent.py — pure-python ligolo-ng v0.9.3 agent.

Connects (TLS) to a stock ligolo-ng proxy, runs a yamux server session, and
dispatches one ligolo envelope per accepted stream. Supports InfoRequest,
ConnectRequest (TCP, IPv4/IPv6), HostPingRequest, AgentKill. Listener* and
FramedUDP are intentionally not implemented in v1 (TCP CONNECT covers the
operator-side tun-routing path — reverse port forwards + UDP ASSOCIATE are
follow-ups).
"""
from __future__ import annotations

import os
import socket
import ssl
import subprocess
import threading
import time
import uuid

from .protocol import (
    MSG_AGENT_KILL, MSG_CONNECT_REQ, MSG_CONNECT_RESP, MSG_HOSTPING_REQ,
    MSG_HOSTPING_RESP, MSG_INFO_REQ, MSG_INFO_REPLY,
    NETWORK_V4, TRANSPORT_TCP,
    read_envelope, write_envelope,
)
from .yamux import YamuxSession, YamuxStream

CONNECT_TIMEOUT = 5.0


# ---- handlers --------------------------------------------------------------
def _netiface(index: int, mtu: int, name: str, hw: bytes, flags: int, addrs: list[str]) -> dict:
    """Build one NetInterface map (shamaton field names from packets.go)."""
    return {
        "Index": index, "MTU": mtu, "Name": name,
        "HardwareAddr": hw, "Flags": flags, "Addresses": addrs,
    }


def _interfaces() -> list[dict]:
    """Return InfoReply interfaces as a list of NetInterface maps."""
    try:
        import netifaces  # optional
    except ImportError:
        netifaces = None  # type: ignore[assignment]
    out: list[dict] = []
    if netifaces is not None:
        for idx, name in enumerate(netifaces.interfaces(), 1):
            addrs: list[str] = []
            info = netifaces.ifaddresses(name)
            for af in (netifaces.AF_INET, netifaces.AF_INET6):
                for a in info.get(af, []):
                    addr = (a.get("addr") or "").split("%", 1)[0]
                    if addr:
                        addrs.append(addr)
            hw = b""
            for a in info.get(netifaces.AF_LINK, []):
                mac = a.get("addr") or ""
                try:
                    hw = bytes.fromhex(mac.replace(":", "")) if mac else b""
                except ValueError:
                    hw = b""
            out.append(_netiface(idx, 1500, name, hw, 0, addrs))
        return out
    # fallback: no netifaces → use `ip -o addr` best-effort
    try:
        r = subprocess.run(["ip", "-o", "addr"], capture_output=True, text=True, timeout=3)
        by_name: dict[str, list[str]] = {}
        for line in r.stdout.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            name, fam, addr = parts[1], parts[2], parts[3].split("/")[0]
            if fam in ("inet", "inet6"):
                by_name.setdefault(name, []).append(addr)
        for idx, (name, addrs) in enumerate(by_name.items(), 1):
            out.append(_netiface(idx, 1500, name, b"", 0, addrs))
    except OSError:
        pass
    if not out:
        out.append(_netiface(1, 1500, "python-agent", b"", 0, ["127.0.0.1"]))
    return out


def _ping(address: str) -> bool:
    try:
        r = subprocess.run(
            ["ping", "-c", "1", "-W", "2", address],
            capture_output=True, timeout=4,
        )
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _relay(stream: YamuxStream, target: socket.socket) -> None:
    """Bidirectional copy between a yamux stream and a TCP socket."""
    def stream_to_target() -> None:
        try:
            while True:
                data = stream.recv(65536)
                if not data:
                    break
                target.sendall(data)
        except OSError:
            pass
        finally:
            try:
                target.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    t = threading.Thread(target=stream_to_target, daemon=True)
    t.start()
    try:
        while True:
            data = target.recv(65536)
            if not data:
                break
            stream.sendall(data)
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass
        try:
            target.close()
        except OSError:
            pass


def _conn_resp(established: bool, reset: bool, framed: bool) -> dict:
    return {"Established": established, "Reset": reset, "FramedUDP": framed}


def _handle_connect_request(stream: YamuxStream, payload: dict) -> None:
    try:
        net_ = int(payload.get("Net", 0))
        transport = int(payload.get("Transport", 0))
        address = str(payload.get("Address", ""))
        port = int(payload.get("Port", 0))
    except (TypeError, ValueError):
        write_envelope(stream, MSG_CONNECT_RESP, _conn_resp(False, False, False))
        return
    if transport != TRANSPORT_TCP:
        # UDP not implemented in v1 — reply cleanly so the proxy doesn't hang.
        write_envelope(stream, MSG_CONNECT_RESP, _conn_resp(False, False, False))
        return
    family = socket.AF_INET if net_ == NETWORK_V4 else socket.AF_INET6
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(CONNECT_TIMEOUT)
    try:
        sock.connect((address, port))
    except OSError as exc:
        reset = isinstance(exc, ConnectionRefusedError)
        try:
            sock.close()
        except OSError:
            pass
        write_envelope(stream, MSG_CONNECT_RESP, _conn_resp(False, reset, False))
        return
    sock.settimeout(None)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    write_envelope(stream, MSG_CONNECT_RESP, _conn_resp(True, False, False))
    _relay(stream, sock)


def _handle_info_request(stream: YamuxStream, session_id: str) -> None:
    hostname = socket.gethostname() or "UNKNOWN"
    username = os.environ.get("USER") or os.environ.get("USERNAME") or "python"
    name = f"{username}@{hostname}"
    write_envelope(stream, MSG_INFO_REPLY, {
        "Name": name, "Interfaces": _interfaces(), "SessionID": session_id,
    })


def _handle_hostping_request(stream: YamuxStream, payload: dict) -> None:
    address = str(payload.get("Address", ""))
    if not address:
        write_envelope(stream, MSG_HOSTPING_RESP, {"Alive": False})
        return
    write_envelope(stream, MSG_HOSTPING_RESP, {"Alive": _ping(address)})


def _handle_stream(stream: YamuxStream, session_id: str) -> None:
    try:
        msg_type, payload = read_envelope(stream)
        if msg_type is None:
            return
        if msg_type == MSG_INFO_REQ:
            _handle_info_request(stream, session_id)
        elif msg_type == MSG_CONNECT_REQ:
            _handle_connect_request(stream, payload or {})
        elif msg_type == MSG_HOSTPING_REQ:
            _handle_hostping_request(stream, payload or {})
        elif msg_type == MSG_AGENT_KILL:
            os._exit(0)
        # Listener* and FramedUDP are not implemented; close the stream silently
    finally:
        try:
            stream.close()
        except OSError:
            pass


# ---- connect loop ----------------------------------------------------------
def _tls_context(ignore_cert: bool, accept_fingerprint: str | None) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if ignore_cert or accept_fingerprint:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _verify_fingerprint(ssock: ssl.SSLSocket, expected_hex: str) -> None:
    import hashlib
    der = ssock.getpeercert(binary_form=True)
    if der is None:
        raise ssl.SSLError("no peer certificate")
    got = hashlib.sha256(der).hexdigest().lower()
    want = expected_hex.lower().replace(":", "").replace(" ", "")
    if got != want:
        raise ssl.SSLError(f"certificate fingerprint mismatch: {got} != {want}")


def run(
    proxy_addr: str,
    *,
    ignore_cert: bool = False,
    accept_fingerprint: str | None = None,
    retry: bool = False,
    retry_delay: float = 5.0,
    reconnect: bool = True,
    reconnect_delay: float = 20.0,
) -> None:
    """Connect to the proxy and run the agent loop; retries/reconnects as requested."""
    host, _, port_s = proxy_addr.rpartition(":")
    if not host:
        raise ValueError(f"expected host:port, got {proxy_addr!r}")
    port = int(port_s)
    ctx = _tls_context(ignore_cert, accept_fingerprint)
    session_id = uuid.uuid4().hex
    established_once = False
    while True:
        try:
            raw = socket.create_connection((host, port), timeout=10)
            ssock = ctx.wrap_socket(raw, server_hostname=host)
            if accept_fingerprint:
                _verify_fingerprint(ssock, accept_fingerprint)
        except OSError as exc:
            if not established_once:
                if not retry:
                    raise
                time.sleep(retry_delay)
                continue
            if not reconnect:
                raise
            time.sleep(reconnect_delay)
            continue
        session = YamuxSession(ssock)
        established_once = True
        try:
            while True:
                stream = session.accept()
                threading.Thread(
                    target=_handle_stream, args=(stream, session_id), daemon=True,
                ).start()
        except OSError:
            session.close()
            if not reconnect:
                return
            time.sleep(reconnect_delay)
