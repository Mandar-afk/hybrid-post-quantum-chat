"""Encrypted record layer: AES-256-GCM, counter nonces, strict sequence numbers (replay protection)."""
import asyncio
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import PROTOCOL
from .framing import FramingError, recv_frame, send_frame

MAX_SEQ = 2**32  # rekey/close long before the 96-bit nonce space is a concern


class ChannelError(Exception):
    pass


class SecureChannel:
    def __init__(self, send_key: bytes, recv_key: bytes, is_client: bool):
        self._send = AESGCM(send_key)
        self._recv = AESGCM(recv_key)
        self._send_dir = b"C" if is_client else b"S"
        self._recv_dir = b"S" if is_client else b"C"
        self._send_seq = 0
        self._recv_seq = 0

    @staticmethod
    def _nonce(seq: int) -> bytes:
        return b"\x00\x00\x00\x00" + struct.pack("!Q", seq)

    def seal(self, plaintext: bytes) -> bytes:
        if self._send_seq >= MAX_SEQ:
            raise ChannelError("sequence space exhausted")
        seq = self._send_seq
        aad = PROTOCOL + self._send_dir + struct.pack("!Q", seq)
        ct = self._send.encrypt(self._nonce(seq), plaintext, aad)
        self._send_seq += 1
        return struct.pack("!Q", seq) + ct

    def open(self, record: bytes) -> bytes:
        if len(record) < 8 + 16:
            raise ChannelError("record too short")
        (seq,) = struct.unpack("!Q", record[:8])
        if seq != self._recv_seq:
            raise ChannelError(f"bad sequence number {seq}, expected {self._recv_seq} (replay/reorder/drop)")
        aad = PROTOCOL + self._recv_dir + record[:8]
        try:
            pt = self._recv.decrypt(self._nonce(seq), record[8:], aad)
        except InvalidTag as e:
            raise ChannelError("authentication failed") from e
        self._recv_seq += 1
        return pt

    async def send(self, writer: asyncio.StreamWriter, plaintext: bytes) -> None:
        await send_frame(writer, self.seal(plaintext))

    async def recv(self, reader: asyncio.StreamReader, max_len: int = 1 << 20) -> bytes:
        try:
            return self.open(await recv_frame(reader, max_len))
        except FramingError as e:
            raise ChannelError(str(e)) from e
