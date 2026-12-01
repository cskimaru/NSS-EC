"""
NSS-EC QUIC Proxy Server
Bridges QUIC transport (from cloud_client.py) to SeaweedFS S3.

Three instances run alongside SeaweedFS — one per simulated CSP:
  CSP 0  AWS-Japan   QUIC :14433  →  SeaweedFS S3 :8333  bucket nss-aws
  CSP 1  GCP-APAC    QUIC :14434  →  SeaweedFS S3 :8334  bucket nss-gcp
  CSP 2  Azure-US    QUIC :14435  →  SeaweedFS S3 :8335  bucket nss-azure

Wire protocol (each QUIC stream = one operation):
  Request:  [1B op][4B key_len][key][4B data_len][data]
  Response: [1B status][4B data_len][data]

  Op codes:   0x01 PUT  0x02 GET  0x03 DELETE
  Status:     0x00 OK   0x01 NOT_FOUND   0x02 ERROR

Usage:
  python infra/quic_proxy.py \\
    --quic-host 133.16.241.50 --quic-port 14433 \\
    --s3-url http://127.0.0.1:8333 --bucket nss-aws

Author: Noah Kimaru | Kyoto Institute of Technology | 2026
"""

import argparse
import asyncio
import io
import struct
import sys
import os

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamDataReceived

CERT = os.path.join(os.path.dirname(__file__), "quic_proxy.crt")
KEY  = os.path.join(os.path.dirname(__file__), "quic_proxy.key")

OP_PUT    = 0x01
OP_GET    = 0x02
OP_DELETE = 0x03
ST_OK        = 0x00
ST_NOT_FOUND = 0x01
ST_ERROR     = 0x02

ALPN = "nss-ec-quic/1"

_S3_CFG = Config(
    max_pool_connections=20,
    connect_timeout=5,
    read_timeout=60,
    retries={"max_attempts": 2, "mode": "adaptive"},
)


def _make_s3(url: str, access_key: str = "minioadmin", secret_key: str = "minioadmin"):
    return boto3.client(
        "s3",
        endpoint_url=url,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name="us-east-1",
        config=_S3_CFG,
    )


class ProxyProtocol(QuicConnectionProtocol):
    """One instance per QUIC connection. Handles all streams concurrently."""

    def __init__(self, *args, s3_client, bucket: str, **kwargs):
        super().__init__(*args, **kwargs)
        self._s3 = s3_client
        self._bucket = bucket
        self._buffers: dict[int, bytearray] = {}

    def quic_event_received(self, event):
        if isinstance(event, StreamDataReceived):
            sid = event.stream_id
            self._buffers.setdefault(sid, bytearray())
            self._buffers[sid].extend(event.data)
            if event.end_stream:
                payload = bytes(self._buffers.pop(sid))
                asyncio.ensure_future(self._handle(sid, payload))

    async def _handle(self, stream_id: int, payload: bytes):
        """Parse request, perform S3 op, send response."""
        try:
            response = await asyncio.get_event_loop().run_in_executor(
                None, self._dispatch, payload
            )
        except Exception as exc:
            msg = str(exc).encode()[:256]
            response = bytes([ST_ERROR]) + struct.pack("!I", len(msg)) + msg

        self._quic.send_stream_data(stream_id, response, end_stream=True)
        self.transmit()

    def _dispatch(self, payload: bytes) -> bytes:
        if len(payload) < 1:
            return bytes([ST_ERROR]) + struct.pack("!I", 0)

        op = payload[0]
        offset = 1

        # Parse key
        if offset + 4 > len(payload):
            return bytes([ST_ERROR]) + struct.pack("!I", 0)
        key_len = struct.unpack("!I", payload[offset:offset+4])[0]
        offset += 4
        key = payload[offset:offset+key_len].decode()
        offset += key_len

        if op == OP_PUT:
            if offset + 4 > len(payload):
                return bytes([ST_ERROR]) + struct.pack("!I", 0)
            data_len = struct.unpack("!I", payload[offset:offset+4])[0]
            offset += 4
            data = payload[offset:offset+data_len]
            self._s3.put_object(Bucket=self._bucket, Key=key, Body=io.BytesIO(data))
            return bytes([ST_OK]) + struct.pack("!I", 0)

        elif op == OP_GET:
            try:
                resp = self._s3.get_object(Bucket=self._bucket, Key=key)
                data = resp["Body"].read()
                return bytes([ST_OK]) + struct.pack("!I", len(data)) + data
            except ClientError as e:
                code = e.response["Error"]["Code"]
                if code in ("NoSuchKey", "404"):
                    return bytes([ST_NOT_FOUND]) + struct.pack("!I", 0)
                raise

        elif op == OP_DELETE:
            try:
                self._s3.delete_object(Bucket=self._bucket, Key=key)
            except Exception:
                pass  # idempotent
            return bytes([ST_OK]) + struct.pack("!I", 0)

        else:
            return bytes([ST_ERROR]) + struct.pack("!I", 0)


async def main(quic_host: str, quic_port: int, s3_url: str, bucket: str,
               access_key: str = "minioadmin", secret_key: str = "minioadmin"):
    s3 = _make_s3(s3_url, access_key, secret_key)

    # Ensure bucket exists
    try:
        s3.head_bucket(Bucket=bucket)
    except ClientError:
        s3.create_bucket(Bucket=bucket)
        print(f"  Created bucket {bucket}")

    cfg = QuicConfiguration(is_client=False)
    cfg.load_cert_chain(CERT, KEY)
    cfg.alpn_protocols = [ALPN]
    cfg.max_datagram_size = 65536

    def make_protocol(*args, **kwargs):
        return ProxyProtocol(*args, s3_client=s3, bucket=bucket, **kwargs)

    async with await serve(quic_host, quic_port,
                           configuration=cfg,
                           create_protocol=make_protocol):
        print(f"QUIC proxy  {quic_host}:{quic_port}  →  {s3_url}  bucket={bucket}",
              flush=True)
        await asyncio.Event().wait()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--quic-host",   default="127.0.0.1")
    p.add_argument("--quic-port",   type=int, required=True)
    p.add_argument("--s3-url",      required=True)
    p.add_argument("--bucket",      required=True)
    p.add_argument("--access-key",  default="minioadmin")
    p.add_argument("--secret-key",  default="minioadmin")
    args = p.parse_args()
    asyncio.run(main(args.quic_host, args.quic_port, args.s3_url, args.bucket,
                     args.access_key, args.secret_key))
