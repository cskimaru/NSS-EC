"""
NSS-EC QUIC Transport Client
Replaces boto3/S3 HTTP as the data-plane transport between the NSS-EC client
and each simulated CSP's storage backend.

WHY QUIC INSTEAD OF TCP/S3
===========================
The NSS-EC encode pipeline stalls the connection while it runs:
  RS(9,6) encode + AES-256-GCM encrypt ≈ 487 ms at 100 MB.

Under TCP, this idle period exceeds Linux TCP_RTO_MIN = 200 ms.
The kernel interprets the silence as packet loss, resets the congestion window
to 1, and re-enters slow-start. Throughput collapses — the "TCP RTO cliff".

QUIC (RFC 9000) eliminates this:
  • UDP-based: no kernel RTO_MIN, no cwnd reset on idle
  • TLS 1.3 built-in: 1-RTT handshake (0-RTT for resumption)
  • Independent streams: shard 0 stalling does not block shard 1
  • ACK-based loss detection: timeout is application-controlled, not kernel

WIRE PROTOCOL (each QUIC stream = one operation)
=================================================
Request:
  [1B: op][4B: key_len, big-endian][key bytes][4B: data_len][data bytes]
  data_len = 0 for GET and DELETE.

Response:
  [1B: status][4B: data_len][data bytes]

Op codes:   0x01 PUT   0x02 GET   0x03 DELETE
Status:     0x00 OK    0x01 NOT_FOUND    0x02 ERROR

USAGE
=====
  # Low-level
  async with QUICEndpoint("133.16.241.50", 14433) as ep:
      await ep.put("file_id/shard_0", nonce + ciphertext)
      data = await ep.get("file_id/shard_0")
      await ep.delete("file_id/shard_0")

  # Synchronous wrapper (called from cloud_client.py)
  with SyncQUICEndpoint("133.16.241.50", 14433) as ep:
      ep.put("file_id/shard_0", data)
      data = ep.get("file_id/shard_0")

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import asyncio
import os
import socket as _socket
import struct
import threading
from contextlib import asynccontextmanager
from typing import Optional

from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import StreamDataReceived

ALPN    = "nss-ec-quic/1"
TIMEOUT = 30.0  # seconds per operation

CERT_FILE = os.path.join(os.path.dirname(__file__), "..", "infra", "quic_proxy.crt")


# ---------------------------------------------------------------------------
# IPv4-forced connect() — replaces aioquic.asyncio.connect()
#
# aioquic's built-in connect() hardcodes AF_INET6 (dual-stack intent).
# On machines with IPv6 disabled, the socket binds to :: silently, the IPv4
# address is mapped to ::ffff:x.x.x.x, and sendto fails without error.
# Zero UDP packets reach the server → ConnectionTerminated → ConnectionError.
#
# This replacement creates AF_INET only and passes a plain (host, port) addr.
# API-compatible with aioquic's connect(): same __aenter__/__aexit__ shape.
# ---------------------------------------------------------------------------
@asynccontextmanager
async def _connect_ipv4(host: str, port: int, *,
                        configuration: QuicConfiguration,
                        create_protocol=QuicConnectionProtocol):
    loop = asyncio.get_running_loop()

    # Resolve — force AF_INET so addr is always a 2-tuple (ip, port)
    infos = await loop.getaddrinfo(host, port,
                                   family=_socket.AF_INET,
                                   type=_socket.SOCK_DGRAM)
    addr = infos[0][4]  # ('127.0.0.1', 14433)

    # TLS server name for ClientHello
    if configuration.server_name is None:
        configuration.server_name = host

    # QUIC connection object (client mode)
    connection = QuicConnection(
        configuration=configuration,
        session_ticket_handler=None,
        token_handler=None,
    )

    # IPv4 UDP socket — no IPv6 involved at all
    sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 0))

    transport, protocol = await loop.create_datagram_endpoint(
        lambda: create_protocol(connection, stream_handler=None),
        sock=sock,
    )
    try:
        protocol.connect(addr, transmit=True)
        await protocol.wait_connected()
        yield protocol
    finally:
        protocol.close()
        await protocol.wait_closed()
        transport.close()

OP_PUT    = 0x01
OP_GET    = 0x02
OP_DELETE = 0x03
ST_OK        = 0x00
ST_NOT_FOUND = 0x01
ST_ERROR     = 0x02


# ---------------------------------------------------------------------------
# Async QUIC protocol — one open connection, N concurrent streams
# ---------------------------------------------------------------------------
class _NSS_QUICProtocol(QuicConnectionProtocol):
    """Maintains per-stream futures; resolves them on stream end."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._buffers: dict[int, bytearray] = {}
        self._futures: dict[int, asyncio.Future] = {}

    def quic_event_received(self, event):
        if isinstance(event, StreamDataReceived):
            sid = event.stream_id
            self._buffers.setdefault(sid, bytearray())
            self._buffers[sid].extend(event.data)
            if event.end_stream:
                raw = bytes(self._buffers.pop(sid, b""))
                fut = self._futures.pop(sid, None)
                if fut and not fut.done():
                    fut.set_result(raw)

    async def _transact(self, payload: bytes) -> bytes:
        """Open a new stream, send payload, await full response."""
        loop = asyncio.get_event_loop()
        sid = self._quic.get_next_available_stream_id()
        fut = loop.create_future()
        self._futures[sid] = fut
        self._quic.send_stream_data(sid, payload, end_stream=True)
        self.transmit()
        return await asyncio.wait_for(fut, timeout=TIMEOUT)

    @staticmethod
    def _encode_request(op: int, key: str, data: bytes = b"") -> bytes:
        key_b = key.encode()
        return (bytes([op]) +
                struct.pack("!I", len(key_b)) + key_b +
                struct.pack("!I", len(data))  + data)

    @staticmethod
    def _decode_response(raw: bytes) -> bytes:
        """Return data payload or raise on error/not-found."""
        if len(raw) < 5:
            raise RuntimeError(f"Truncated QUIC response ({len(raw)} bytes)")
        status = raw[0]
        data_len = struct.unpack("!I", raw[1:5])[0]
        data = raw[5:5+data_len]
        if status == ST_OK:
            return data
        if status == ST_NOT_FOUND:
            raise KeyError("QUIC proxy: key not found")
        raise RuntimeError(f"QUIC proxy error: {data.decode(errors='replace')}")

    async def put(self, key: str, data: bytes) -> None:
        payload = self._encode_request(OP_PUT, key, data)
        raw = await self._transact(payload)
        self._decode_response(raw)   # raises on error

    async def get(self, key: str) -> bytes:
        payload = self._encode_request(OP_GET, key)
        raw = await self._transact(payload)
        return self._decode_response(raw)

    async def delete(self, key: str) -> None:
        payload = self._encode_request(OP_DELETE, key)
        raw = await self._transact(payload)
        self._decode_response(raw)


# ---------------------------------------------------------------------------
# Async context-manager endpoint
# ---------------------------------------------------------------------------
class QUICEndpoint:
    """
    Async context manager — opens one QUIC connection per instance.
    Use for a burst of operations against the same CSP proxy.

    Example:
        async with QUICEndpoint("133.16.241.50", 14433) as ep:
            await asyncio.gather(ep.put("k1", d1), ep.put("k2", d2))
    """

    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self._cm = None
        self._proto: Optional[_NSS_QUICProtocol] = None

    async def __aenter__(self) -> "_NSS_QUICProtocol":
        cfg = QuicConfiguration(is_client=True, cafile=CERT_FILE)
        cfg.alpn_protocols = [ALPN]
        cfg.max_datagram_size = 65536

        self._cm = _connect_ipv4(
            self.host, self.port,
            configuration=cfg,
            create_protocol=_NSS_QUICProtocol,
        )
        self._proto = await self._cm.__aenter__()
        return self._proto

    async def __aexit__(self, *exc):
        if self._cm:
            await self._cm.__aexit__(*exc)

    # Convenience pass-throughs so callers can use the endpoint directly
    async def put(self, key: str, data: bytes) -> None:
        await self._proto.put(key, data)

    async def get(self, key: str) -> bytes:
        return await self._proto.get(key)

    async def delete(self, key: str) -> None:
        await self._proto.delete(key)


# ---------------------------------------------------------------------------
# Synchronous wrapper — used by cloud_client.py (which is synchronous)
# ---------------------------------------------------------------------------
class SyncQUICEndpoint:
    """
    Thread-safe synchronous QUIC endpoint.
    Owns a private event loop running in a background daemon thread.
    Keeps one persistent QUIC connection open per instance.

    Usage:
        ep = SyncQUICEndpoint("133.16.241.50", 14433)
        ep.put("file_id/shard_0", data)
        data = ep.get("file_id/shard_0")
        ep.delete("file_id/shard_0")
        ep.close()

    Or as a context manager:
        with SyncQUICEndpoint("133.16.241.50", 14433) as ep:
            ep.put("key", data)
    """

    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever,
                                         daemon=True, name=f"quic-{port}")
        self._thread.start()
        self._proto: Optional[_NSS_QUICProtocol] = None
        self._cm = None
        # Open connection eagerly
        fut = asyncio.run_coroutine_threadsafe(self._connect(), self._loop)
        fut.result(timeout=10)

    async def _connect(self):
        cfg = QuicConfiguration(is_client=True, cafile=CERT_FILE)
        cfg.alpn_protocols = [ALPN]
        cfg.max_datagram_size = 65536
        self._cm = _connect_ipv4(
            self.host, self.port,
            configuration=cfg,
            create_protocol=_NSS_QUICProtocol,
        )
        self._proto = await self._cm.__aenter__()

    def _run(self, coro):
        fut = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return fut.result(timeout=TIMEOUT + 5)

    def put(self, key: str, data: bytes) -> None:
        self._run(self._proto.put(key, data))

    def get(self, key: str) -> bytes:
        return self._run(self._proto.get(key))

    def delete(self, key: str) -> None:
        self._run(self._proto.delete(key))

    def close(self):
        if self._cm:
            asyncio.run_coroutine_threadsafe(
                self._cm.__aexit__(None, None, None), self._loop
            ).result(timeout=5)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=3)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
