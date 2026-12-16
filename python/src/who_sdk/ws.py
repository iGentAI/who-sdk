from __future__ import annotations

import base64
import hashlib
import json
import queue
import secrets
import select
import socket
import ssl
import struct
import threading
import time
from typing import Any, Callable
from urllib.parse import urlparse

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
DEFAULT_MAX_PAYLOAD_BYTES = 1024 * 1024
VALID_OPCODES = {0x0, 0x1, 0x2, 0x8, 0x9, 0xA}


def _build_client_frame(opcode: int, payload: bytes) -> bytes:
    length = len(payload)
    mask = secrets.token_bytes(4)
    if length < 126:
        header = bytes([0x80 | (opcode & 0x0F), 0x80 | length])
    elif length < 65536:
        header = struct.pack("!BBH", 0x80 | (opcode & 0x0F), 0x80 | 126, length)
    else:
        header = struct.pack("!BBQ", 0x80 | (opcode & 0x0F), 0x80 | 127, length)
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return header + mask + masked


def _truncate_utf8_bytes(text: str, max_bytes: int = 123) -> bytes:
    raw = str(text or "").encode("utf-8")
    if len(raw) <= max_bytes:
        return raw
    end = max_bytes
    while end > 0 and (raw[end] & 0xC0) == 0x80:
        end -= 1
    return raw[:end]


def _is_valid_wire_close_code(code: int) -> bool:
    """RFC 6455 §7.4.1 / IANA valid wire Close status codes."""
    if isinstance(code, bool) or not isinstance(code, int):
        return False
    if 3000 <= code <= 4999:
        return True
    return (1000 <= code <= 1003) or (1007 <= code <= 1014)


def _has_header_token(raw_header: str, token: str) -> bool:
    return any(part.strip().lower() == token for part in str(raw_header or "").split(","))


class _WSProtocolError(Exception):
    def __init__(self, close_code: int, message: str) -> None:
        super().__init__(message)
        self.close_code = close_code if _is_valid_wire_close_code(close_code) else 1002


def _make_wakeup_pair() -> tuple[socket.socket | None, socket.socket | None]:
    try:
        r, w = socket.socketpair()
        r.setblocking(False)
        w.setblocking(False)
        return r, w
    except OSError:
        return None, None


class DoorbellConnection:
    """Zero-extra-dependency RFC 6455 WebSocket client for Who real-time Doorbell push & tunnels.

    All socket reads and writes execute exclusively on the internal I/O thread so OpenSSL
    `ssl.SSLSocket` instances are never accessed concurrently across threads.
    """

    def __init__(
        self,
        url: str,
        *,
        headers_factory: Callable[[], dict[str, str]],
        on_event: Callable[[dict[str, Any]], None] | None = None,
        on_text: Callable[[str], None] | None = None,
        on_state: Callable[[str, str | None], None] | None = None,
        on_close: Callable[[int, str], None] | None = None,
        ping_interval: float = 25.0,
        max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
        auto_reconnect: bool = True,
        auto_start: bool = True,
    ) -> None:
        self.url = url
        self._headers_factory = headers_factory
        self._on_event = on_event
        self._on_text = on_text
        self._on_state = on_state
        self._on_close = on_close
        self._ping_interval = ping_interval
        self._max_payload_bytes = max_payload_bytes
        self._auto_reconnect = auto_reconnect
        self._stop = threading.Event()
        self._sock_lock = threading.Lock()
        self._connecting_sock: socket.socket | None = None
        self._connected = False
        self._close_req: tuple[int, str] | None = None
        self._out_queue: queue.Queue[bytes] = queue.Queue()
        self._wake_lock = threading.Lock()
        self._wake_r, self._wake_w = _make_wakeup_pair()
        self._started = False
        self._thread = threading.Thread(target=self._run_loop, name="who-doorbell", daemon=True)
        if auto_start:
            self.start()

    def start(self) -> None:
        if not self._started:
            self._started = True
            self._thread.start()

    def set_handlers(
        self,
        *,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        on_text: Callable[[str], None] | None = None,
        on_state: Callable[[str, str | None], None] | None = None,
        on_close: Callable[[int, str], None] | None = None,
    ) -> None:
        if on_event is not None:
            self._on_event = on_event
        if on_text is not None:
            self._on_text = on_text
        if on_state is not None:
            self._on_state = on_state
        if on_close is not None:
            self._on_close = on_close

    def _signal_wakeup(self) -> None:
        with self._wake_lock:
            w = self._wake_w
            if w is None:
                return
            try:
                w.send(b"\x01")
            except OSError:
                pass

    def _drain_wakeup(self) -> None:
        r = self._wake_r
        if r is None:
            return
        try:
            while True:
                data = r.recv(1024)
                if not data:
                    break
        except OSError:
            pass

    def _close_wakeup_pair(self) -> None:
        with self._wake_lock:
            for s in (self._wake_r, self._wake_w):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            self._wake_r = None
            self._wake_w = None

    def send_text(self, text: str) -> None:
        frame = _build_client_frame(0x1, str(text).encode("utf-8"))
        with self._sock_lock:
            if not self._connected or self._stop.is_set():
                raise ConnectionError("WebSocket is not connected")
            self._out_queue.put(frame)
        self._signal_wakeup()

    def send(self, text: str) -> None:
        self.send_text(text)

    def _emit_state(self, state: str, reason: str | None = None) -> None:
        if self._on_state:
            try:
                self._on_state(state, reason)
            except Exception:
                pass

    def _clear_out_queue(self) -> None:
        while True:
            try:
                self._out_queue.get_nowait()
            except queue.Empty:
                break

    def _flush_outbound(self, sock: socket.socket, *, write_timeout: float = 15.0) -> None:
        while True:
            try:
                frame = self._out_queue.get_nowait()
            except queue.Empty:
                return
            sock.settimeout(write_timeout)
            sock.sendall(frame)

    def _open_socket(self) -> tuple[socket.socket, bytes]:
        parsed = urlparse(self.url)
        is_tls = parsed.scheme in ("wss", "https")
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if is_tls else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        sock: socket.socket | None = None
        try:
            raw_sock = socket.create_connection((host, port), timeout=15.0)
            sock = raw_sock
            with self._sock_lock:
                if self._stop.is_set():
                    raise ConnectionError("WebSocket closed during connect")
                self._connecting_sock = sock

            if is_tls:
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(raw_sock, server_hostname=host)
                with self._sock_lock:
                    if self._stop.is_set():
                        raise ConnectionError("WebSocket closed during TLS handshake")
                    self._connecting_sock = sock

            ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
            host_header = parsed.netloc
            req_headers = dict(self._headers_factory())
            req_headers.update(
                {
                    "Host": host_header,
                    "Connection": "Upgrade",
                    "Upgrade": "websocket",
                    "Sec-WebSocket-Version": "13",
                    "Sec-WebSocket-Key": ws_key,
                }
            )
            lines = [f"GET {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in req_headers.items()] + ["", ""]
            sock.settimeout(15.0)
            sock.sendall("\r\n".join(lines).encode("utf-8"))

            resp_buf = bytearray()
            while b"\r\n\r\n" not in resp_buf:
                chunk = sock.recv(4096)
                if not chunk:
                    raise ConnectionError("WebSocket upgrade failed: EOF")
                resp_buf.extend(chunk)
                if len(resp_buf) > 16384:
                    raise ConnectionError("WebSocket upgrade header too large")

            head_end = resp_buf.index(b"\r\n\r\n")
            head_text = bytes(resp_buf[:head_end]).decode("latin-1")
            remainder = bytes(resp_buf[head_end + 4 :])
            header_lines = head_text.split("\r\n")
            status_line = header_lines[0] if header_lines else ""
            if " 101 " not in status_line:
                raise ConnectionError(f"WebSocket upgrade rejected: {status_line}")

            resp_hdrs: dict[str, str] = {}
            for line in header_lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    key = k.strip().lower()
                    val = v.strip()
                    resp_hdrs[key] = f"{resp_hdrs[key]}, {val}" if key in resp_hdrs else val
            expected = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
            unsolicited_ext = bool(resp_hdrs.get("sec-websocket-extensions", "").strip())
            unsolicited_proto = bool(resp_hdrs.get("sec-websocket-protocol", "").strip())
            if (
                resp_hdrs.get("upgrade", "").strip().lower() != "websocket"
                or not _has_header_token(resp_hdrs.get("connection", ""), "upgrade")
                or resp_hdrs.get("sec-websocket-accept") != expected
                or unsolicited_ext
                or unsolicited_proto
            ):
                raise ConnectionError("Invalid WebSocket upgrade handshake headers")

            with self._sock_lock:
                self._connecting_sock = None
            return sock, remainder
        except Exception:
            with self._sock_lock:
                self._connecting_sock = None
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            raise

    def _run_loop(self) -> None:
        attempt = 0
        try:
            while not self._stop.is_set():
                close_code = 1006
                close_reason = "disconnected"
                close_sent = False
                sock: socket.socket | None = None
                try:
                    self._emit_state("connecting")
                    sock, remainder = self._open_socket()
                    with self._sock_lock:
                        if self._stop.is_set():
                            raise EOFError("closed")
                        self._connected = True
                    attempt = 0
                    self._emit_state("connected")

                    buf = bytearray(remainder)
                    last_ping = time.monotonic()
                    frag_opcode = 0
                    frag_parts: list[bytes] = []
                    frag_size = 0

                    while not self._stop.is_set():
                        self._flush_outbound(sock)

                        if self._ping_interval > 0 and (time.monotonic() - last_ping) >= self._ping_interval:
                            sock.settimeout(15.0)
                            sock.sendall(_build_client_frame(0x1, b"ping"))
                            last_ping = time.monotonic()

                        # Parse any complete frames in buffer
                        while not self._stop.is_set() and len(buf) >= 2:
                            b0, b1 = buf[0], buf[1]
                            fin = (b0 & 0x80) != 0
                            rsv = b0 & 0x70
                            opcode = b0 & 0x0F
                            masked = (b1 & 0x80) != 0
                            plen = b1 & 0x7F
                            offset = 2

                            if rsv != 0 or opcode not in VALID_OPCODES or masked:
                                raise _WSProtocolError(1002, "Invalid RFC 6455 frame received")
                            if (opcode & 0x08) != 0 and (not fin or plen > 125):
                                raise _WSProtocolError(1002, "Invalid control frame")
                            if plen == 126:
                                if len(buf) < 4:
                                    break
                                plen = struct.unpack("!H", buf[2:4])[0]
                                offset = 4
                            elif plen == 127:
                                if len(buf) < 10:
                                    break
                                plen = struct.unpack("!Q", buf[2:10])[0]
                                if (plen >> 63) != 0:
                                    raise _WSProtocolError(1002, "Invalid 64-bit payload length MSB")
                                offset = 10
                            if plen > self._max_payload_bytes:
                                raise _WSProtocolError(1009, "Frame exceeds max payload size")
                            if len(buf) < offset + plen:
                                break

                            payload = bytes(buf[offset : offset + plen])
                            del buf[: offset + plen]

                            if opcode == 0x9:
                                sock.settimeout(15.0)
                                sock.sendall(_build_client_frame(0xA, payload))
                            elif opcode == 0xA:
                                continue
                            elif opcode == 0x8:
                                if len(payload) == 1:
                                    raise _WSProtocolError(1002, "Invalid 1-byte close frame")
                                if len(payload) == 0:
                                    # RFC 6455 §7.4.1: echo empty Close frame and report 1005 (never write 1005 on wire)
                                    try:
                                        sock.settimeout(1.0)
                                        sock.sendall(_build_client_frame(0x8, b""))
                                        close_sent = True
                                    except OSError:
                                        pass
                                    close_code = 1005
                                    close_reason = ""
                                    raise EOFError("")
                                wire_code = struct.unpack("!H", payload[:2])[0]
                                if not _is_valid_wire_close_code(wire_code):
                                    raise _WSProtocolError(1002, f"Invalid close status code {wire_code}")
                                try:
                                    reason_text = payload[2:].decode("utf-8") if len(payload) > 2 else ""
                                except UnicodeDecodeError as ude:
                                    raise _WSProtocolError(1007, "Invalid UTF-8 in close reason") from ude
                                try:
                                    sock.settimeout(1.0)
                                    sock.sendall(_build_client_frame(0x8, payload[:2]))
                                    close_sent = True
                                except OSError:
                                    pass
                                close_code = wire_code
                                close_reason = reason_text
                                raise EOFError(close_reason)
                            elif opcode == 0x0:
                                if not frag_opcode:
                                    raise _WSProtocolError(1002, "Unexpected continuation frame")
                                frag_size += len(payload)
                                if frag_size > self._max_payload_bytes:
                                    raise _WSProtocolError(1009, "Fragmented message exceeds limit")
                                frag_parts.append(payload)
                                if fin:
                                    full = b"".join(frag_parts)
                                    op = frag_opcode
                                    frag_opcode = 0
                                    frag_parts.clear()
                                    frag_size = 0
                                    if op == 0x1:
                                        try:
                                            decoded = full.decode("utf-8")
                                        except UnicodeDecodeError as ude:
                                            raise _WSProtocolError(1007, "Invalid UTF-8 in text frame") from ude
                                        self._deliver_text(decoded)
                            else:
                                if frag_opcode:
                                    raise _WSProtocolError(1002, "Interleaved frame during fragmentation")
                                if fin:
                                    if opcode == 0x1:
                                        try:
                                            decoded = payload.decode("utf-8")
                                        except UnicodeDecodeError as ude:
                                            raise _WSProtocolError(1007, "Invalid UTF-8 in text frame") from ude
                                        self._deliver_text(decoded)
                                else:
                                    frag_opcode = opcode
                                    frag_parts = [payload]
                                    frag_size = len(payload)

                        if self._stop.is_set():
                            break
                        if not self._out_queue.empty():
                            self._flush_outbound(sock)
                        if len(buf) > self._max_payload_bytes + 16384:
                            raise _WSProtocolError(1009, "Receive buffer exceeded limit")

                        if isinstance(sock, ssl.SSLSocket) and sock.pending() > 0:
                            sock.settimeout(1.0)
                            chunk = sock.recv(16384)
                            if not chunk:
                                break
                            buf.extend(chunk)
                            continue

                        wait_sec = 0.05 if self._wake_r is None else 1.0
                        if self._ping_interval > 0:
                            until_ping = max(0.01, self._ping_interval - (time.monotonic() - last_ping))
                            wait_sec = min(wait_sec, until_ping)
                        read_fds = [sock] + ([self._wake_r] if self._wake_r is not None else [])
                        readable, _, _ = select.select(read_fds, [], [], wait_sec)
                        if self._wake_r is not None and self._wake_r in readable:
                            self._drain_wakeup()
                        if sock in readable:
                            sock.settimeout(1.0)
                            try:
                                chunk = sock.recv(16384)
                            except (socket.timeout, ssl.SSLWantReadError):
                                continue
                            if not chunk:
                                break
                            buf.extend(chunk)
                except _WSProtocolError as exc:
                    close_code = exc.close_code
                    close_reason = str(exc) or close_reason
                    if sock is not None and not close_sent:
                        try:
                            sock.settimeout(1.0)
                            reason_bytes = _truncate_utf8_bytes(close_reason, 123)
                            sock.sendall(_build_client_frame(0x8, struct.pack("!H", close_code) + reason_bytes))
                            close_sent = True
                        except OSError:
                            pass
                except Exception as exc:
                    if not close_sent:
                        close_reason = str(exc) or close_reason
                finally:
                    with self._sock_lock:
                        self._connected = False
                        close_req = self._close_req
                        self._close_req = None
                    if sock is not None:
                        try:
                            self._flush_outbound(sock, write_timeout=1.0)
                        except OSError:
                            pass
                        if close_req is not None and not close_sent:
                            c_code, c_reason = close_req
                            wire_code = c_code if _is_valid_wire_close_code(c_code) else 1000
                            try:
                                sock.settimeout(1.0)
                                reason_bytes = _truncate_utf8_bytes(c_reason, 123)
                                sock.sendall(_build_client_frame(0x8, struct.pack("!H", wire_code) + reason_bytes))
                                close_sent = True
                            except OSError:
                                pass
                        if close_sent:
                            try:
                                sock.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                        try:
                            sock.close()
                        except OSError:
                            pass
                    self._clear_out_queue()

                if close_code == 4003:
                    self._stop.set()
                    self._emit_state("revoked", close_reason or "device_revoked")
                    if self._on_close:
                        try:
                            self._on_close(close_code, close_reason or "device_revoked")
                        except Exception:
                            pass
                    return
                if self._stop.is_set() or not self._auto_reconnect:
                    self._emit_state("disconnected", close_reason)
                    if self._on_close:
                        try:
                            self._on_close(close_code, close_reason)
                        except Exception:
                            pass
                    return
                attempt += 1
                delay = min(15.0, 0.4 * (2 ** min(attempt, 5)))
                self._emit_state("reconnecting", close_reason)
                self._stop.wait(delay)
        finally:
            self._close_wakeup_pair()

    def _deliver_text(self, text: str) -> None:
        if text == "pong":
            return
        if self._on_text:
            try:
                self._on_text(text)
            except Exception:
                pass
        if self._on_event:
            try:
                ev = json.loads(text)
            except Exception:
                return
            if isinstance(ev, dict) and ev.get("type") != "pong":
                try:
                    self._on_event(ev)
                except Exception:
                    pass

    def close(self, code: int = 1000, reason: str = "normal") -> None:
        wire_code = code if _is_valid_wire_close_code(code) else 1000
        with self._sock_lock:
            if self._close_req is None:
                self._close_req = (wire_code, reason)
            self._stop.set()
            conn_sock = self._connecting_sock
        if conn_sock is not None:
            try:
                conn_sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn_sock.close()
            except OSError:
                pass
        self._signal_wakeup()
        if self._started and self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=2.0)
