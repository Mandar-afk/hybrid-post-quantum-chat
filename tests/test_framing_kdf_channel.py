import asyncio

import pytest

from hpqchat.channel import ChannelError, SecureChannel
from hpqchat.framing import MAX_FRAME, FramingError, pack_fields, recv_frame, unpack_fields
from hpqchat.kdf import derive_keys, transcript_hash


def run(coro):
    return asyncio.run(coro)


def test_pack_unpack_roundtrip():
    f = [b"", b"a", b"x" * 1000]
    assert unpack_fields(pack_fields(f), 3) == f


@pytest.mark.parametrize("data,n", [(b"\x00\x00\x00\x05ab", 1), (b"\x00\x00", 1), (pack_fields([b"a"]), 2)])
def test_unpack_rejects_malformed(data, n):
    with pytest.raises(FramingError):
        unpack_fields(data, n)


def test_recv_frame_handles_partial_reads():
    async def go():
        r = asyncio.StreamReader()
        payload = b"hello world" * 10
        wire = len(payload).to_bytes(4, "big") + payload
        for i in range(0, len(wire), 3):  # feed 3 bytes at a time
            r.feed_data(wire[i : i + 3])
        return await recv_frame(r)

    assert run(go()).startswith(b"hello world")


def test_recv_frame_rejects_oversize_and_truncated():
    async def oversize():
        r = asyncio.StreamReader()
        r.feed_data((MAX_FRAME + 1).to_bytes(4, "big"))
        await recv_frame(r)

    async def truncated():
        r = asyncio.StreamReader()
        r.feed_data(b"\x00\x00\x00\x10abc")
        r.feed_eof()
        await recv_frame(r)

    with pytest.raises(FramingError):
        run(oversize())
    with pytest.raises(FramingError):
        run(truncated())


def test_kdf_properties():
    a, b = derive_keys(b"x" * 32, b"y" * 32, b"t" * 32)
    assert len(a) == len(b) == 32 and a != b
    assert derive_keys(b"x" * 32, b"y" * 32, b"t" * 32) == (a, b)
    assert derive_keys(b"X" * 32, b"y" * 32, b"t" * 32)[0] != a  # classical secret matters
    assert derive_keys(b"x" * 32, b"Y" * 32, b"t" * 32)[0] != a  # PQ secret matters
    assert derive_keys(b"x" * 32, b"y" * 32, b"T" * 32)[0] != a  # transcript matters
    assert transcript_hash(b"ab", b"c") != transcript_hash(b"a", b"bc")  # unambiguous encoding


def pair():
    c2s, s2c = b"1" * 32, b"2" * 32
    return SecureChannel(c2s, s2c, True), SecureChannel(s2c, c2s, False)


def test_channel_roundtrip_both_directions():
    c, s = pair()
    for i in range(5):
        assert s.open(c.seal(b"m%d" % i)) == b"m%d" % i
        assert c.open(s.seal(b"r%d" % i)) == b"r%d" % i


def test_channel_rejects_tamper_replay_reorder_reflection():
    c, s = pair()
    r0, r1 = c.seal(b"zero"), c.seal(b"one")
    with pytest.raises(ChannelError):
        s.open(r1)  # out of order / dropped
    assert s.open(r0) == b"zero"
    with pytest.raises(ChannelError):
        s.open(r0)  # replay
    bad = bytearray(r1)
    bad[-1] ^= 1
    with pytest.raises(ChannelError):
        s.open(bytes(bad))  # tamper
    assert s.open(r1) == b"one"  # failed attempts must not advance state
    c2, _ = pair()
    with pytest.raises(ChannelError):
        c2.open(c2.seal(b"echo"))  # reflection: own record is not valid inbound


def test_nonces_unique():
    c, _ = pair()
    nonces = {c.seal(b"x")[:8] for _ in range(1000)}
    assert len(nonces) == 1000
