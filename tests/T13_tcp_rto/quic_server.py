"""
QUIC server for T13 — receives encoded NSS-EC shard bundles over QUIC streams.

Each QUIC stream carries one shard identified by a 4-byte big-endian shard index
followed by the raw ciphertext bytes (nonce prepended).  The server echoes
the shard index back as a 4-byte acknowledgement so the client can confirm delivery.

The server also accepts a special control stream (shard index 0xFFFFFFFF) whose
payload is a JSON-encoded metadata packet (Shamir shares + key bundles); the server
echoes the same 4-byte magic as acknowledgement.

Usage: python quic_server.py [--host 127.0.0.1] [--port 4433]
       (started as a subprocess by T13 run.py)
"""

import asyncio
import json
import struct
import os
import sys
import argparse

from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamDataReceived

CERT = os.path.join(os.path.dirname(__file__), "server.crt")
KEY  = os.path.join(os.path.dirname(__file__), "server.key")

CTRL_MAGIC = 0xFFFFFFFF  # stream carrying metadata (shares + key bundles)


class ShardServerProtocol(QuicConnectionProtocol):
    """Accepts shard streams, echoes ack. Stores nothing — pure transport test."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._buffers: dict[int, bytes] = {}

    def quic_event_received(self, event):
        if isinstance(event, StreamDataReceived):
            sid = event.stream_id
            self._buffers.setdefault(sid, b"")
            self._buffers[sid] += event.data

            if event.end_stream:
                payload = self._buffers.pop(sid)
                if len(payload) >= 4:
                    shard_id = struct.unpack("!I", payload[:4])[0]
                else:
                    shard_id = 0
                # Echo ack
                self._quic.send_stream_data(sid, struct.pack("!I", shard_id), end_stream=True)
                self.transmit()


async def main(host: str, port: int):
    cfg = QuicConfiguration(is_client=False)
    cfg.load_cert_chain(CERT, KEY)
    cfg.alpn_protocols = ["nss-ec-quic"]

    async with await serve(host, port, configuration=cfg,
                           create_protocol=ShardServerProtocol):
        print(f"QUIC server listening on {host}:{port}", flush=True)
        await asyncio.Event().wait()  # run until killed


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=4433)
    args = p.parse_args()
    asyncio.run(main(args.host, args.port))
