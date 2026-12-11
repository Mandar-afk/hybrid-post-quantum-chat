import asyncio
import contextlib
import json

import pytest

from hpqchat.client import connect
from hpqchat.framing import recv_frame, send_frame
from hpqchat.handshake import HandshakeError, client_handshake
from hpqchat.identity import Identity, PeerStore
from hpqchat.server import serve


@contextlib.asynccontextmanager
async def running(*servers):
    """Close listeners on exit WITHOUT wait_closed(): it blocks on connections still open."""
    try:
        yield
    finally:
        for s in servers:
            s.close()


async def start(identity):
    server = await serve("127.0.0.1", 0, identity)
    return server, server.sockets[0].getsockname()[1]


async def tofu_connect(port, name, ident, peers, trust=True):
    return await connect("127.0.0.1", port, name, ident, peers, lambda fp: trust)


def test_handshake_and_two_user_chat(server_identity, client_identity):
    async def go():
        server, port = await start(server_identity)
        async with running(server):
            ra, wa, ca, fp = await tofu_connect(port, "alice", client_identity, PeerStore(None))
            assert fp == server_identity.fingerprint
            rb, wb, cb, _ = await tofu_connect(port, "bob", Identity.generate(), PeerStore(None))
            json.loads(await ca.recv(ra))  # welcome
            await ca.send(wa, json.dumps({"t": "msg", "text": "hi bob"}).encode())
            seen = []
            for _ in range(5):  # bob: welcome, then maybe sys, then msg
                m = json.loads(await asyncio.wait_for(cb.recv(rb), 5))
                seen.append(m)
                if m["t"] == "msg":
                    break
            assert any(m["t"] == "msg" and m["from"] == "alice" and m["text"] == "hi bob" for m in seen)
            wa.close(); wb.close()

    asyncio.run(go())


def test_duplicate_name_rejected(server_identity, client_identity):
    async def go():
        server, port = await start(server_identity)
        async with running(server):
            ra, wa, ca, _ = await tofu_connect(port, "same", client_identity, PeerStore(None))
            rb, wb, cb, _ = await tofu_connect(port, "same", Identity.generate(), PeerStore(None))
            m = json.loads(await asyncio.wait_for(cb.recv(rb), 5))
            assert m["t"] == "error"
            wa.close(); wb.close()

    asyncio.run(go())


def test_unknown_server_not_trusted_is_refused(server_identity, client_identity):
    async def go():
        server, port = await start(server_identity)
        async with running(server):
            with pytest.raises(HandshakeError):
                await tofu_connect(port, "a", client_identity, PeerStore(None), trust=False)

    asyncio.run(go())


def test_impersonation_detected_by_pinning(server_identity, client_identity):
    async def go():
        real, real_port = await start(server_identity)
        fake, fake_port = await start(Identity.generate())  # attacker has a different identity key
        async with running(real, fake):
            peers = PeerStore(None)
            _, w0, _, _ = await tofu_connect(real_port, "a", client_identity, peers)  # pins real server
            w0.close()
            label = f"127.0.0.1:{real_port}"  # the attacker answers to this same label
            assert peers.check(label, server_identity.fingerprint) == "match"
            r, wr = await asyncio.open_connection("127.0.0.1", fake_port)
            try:
                with pytest.raises(HandshakeError, match="IDENTITY CHANGED"):
                    await client_handshake(r, wr, client_identity, peers, label)
            finally:
                wr.close()

    asyncio.run(go())


def test_tampered_server_hello_rejected(server_identity, client_identity):
    """In-path attacker flips one byte of the ServerHello: client must abort."""

    async def go():
        server, sport = await start(server_identity)

        async def mitm(cr, cw):
            sr, sw = await asyncio.open_connection("127.0.0.1", sport)
            await send_frame(sw, await recv_frame(cr))
            sh = bytearray(await recv_frame(sr))
            sh[len(sh) // 2] ^= 0x01
            await send_frame(cw, bytes(sh))
            await asyncio.sleep(0.2)
            cw.close(); sw.close()

        proxy = await asyncio.start_server(mitm, "127.0.0.1", 0)
        pport = proxy.sockets[0].getsockname()[1]
        async with running(server, proxy):
            r, w = await asyncio.open_connection("127.0.0.1", pport)
            try:
                with pytest.raises(HandshakeError):
                    await client_handshake(r, w, client_identity, PeerStore(None), "x", lambda fp: True)
            finally:
                w.close()

    asyncio.run(go())


def test_garbage_and_oversize_do_not_crash_server(server_identity, client_identity):
    async def go():
        server, port = await start(server_identity)
        async with running(server):
            for junk in (b"\xff\xff\xff\xff", b"\x00\x00\x00\x03abc", b""):
                r, w = await asyncio.open_connection("127.0.0.1", port)
                w.write(junk); await w.drain(); w.close()
            await asyncio.sleep(0.2)
            _, w, _, _ = await tofu_connect(port, "ok", client_identity, PeerStore(None))  # still serving
            w.close()

    asyncio.run(go())
