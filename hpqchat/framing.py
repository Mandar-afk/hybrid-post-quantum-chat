"""Length-prefixed framing and field packing. Never trusts a length from the wire."""
import asyncio
import struct

MAX_FRAME = 1 << 20  # 1 MiB hard cap on any frame


class FramingError(Exception):
    pass


async def send_frame(writer: asyncio.StreamWriter, payload: bytes) -> None:
    if len(payload) > MAX_FRAME:
        raise FramingError("frame too large")
    writer.write(struct.pack("!I", len(payload)) + payload)
    await writer.drain()


async def recv_frame(reader: asyncio.StreamReader, max_len: int = MAX_FRAME) -> bytes:
    try:
        (n,) = struct.unpack("!I", await reader.readexactly(4))
        if n > max_len:
            raise FramingError(f"frame of {n} bytes exceeds limit {max_len}")
        return await reader.readexactly(n)
    except asyncio.IncompleteReadError as e:
        raise FramingError("connection closed mid-frame") from e


def pack_fields(fields: list[bytes]) -> bytes:
    return b"".join(struct.pack("!I", len(f)) + f for f in fields)


def unpack_fields(data: bytes, expected: int) -> list[bytes]:
    out, i = [], 0
    while i < len(data):
        if i + 4 > len(data):
            raise FramingError("truncated field header")
        (n,) = struct.unpack("!I", data[i : i + 4])
        i += 4
        if i + n > len(data):
            raise FramingError("truncated field body")
        out.append(data[i : i + n])
        i += n
    if len(out) != expected:
        raise FramingError(f"expected {expected} fields, got {len(out)}")
    return out
