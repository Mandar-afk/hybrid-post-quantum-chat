"""Chat server: one authenticated, encrypted channel per client; messages are relayed to everyone.

NOTE: this is hop-by-hop encryption. The server sees plaintext. See THREAT_MODEL.md.
"""
import argparse
import asyncio
import json
import logging
import re
import time

from .channel import ChannelError
from .handshake import HandshakeError, server_handshake
from .identity import Identity, default_home

log = logging.getLogger("hpqchat.server")
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
MAX_MSG = 4096


class ChatServer:
    def __init__(self, identity: Identity):
        self.identity = identity
        self.clients: dict[str, tuple[object, asyncio.StreamWriter]] = {}  # name -> (channel, writer)

    async def _send(self, name: str, obj: dict) -> None:
        chan, writer = self.clients[name]
        await chan.send(writer, json.dumps(obj).encode())

    async def broadcast(self, obj: dict, skip: str | None = None) -> None:
        for name in list(self.clients):
            if name != skip:
                try:
                    await self._send(name, obj)
                except Exception:  # a dead client must not break the others
                    self.clients.pop(name, None)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        name = None
        try:
            try:
                chan, fp = await server_handshake(reader, writer, self.identity)
            except HandshakeError as e:
                log.warning("handshake from %s rejected: %s", peer, e)
                return
            hello = json.loads(await chan.recv(reader, 4096))
            cand = hello.get("name", "") if hello.get("t") == "hello" else ""
            if not NAME_RE.match(cand) or cand in self.clients:
                await chan.send(writer, json.dumps({"t": "error", "text": "invalid or taken name"}).encode())
                return
            name = cand
            self.clients[name] = (chan, writer)
            log.info("%s joined from %s fp=%s", name, peer, fp[:16])
            await self._send(name, {"t": "sys", "text": f"welcome {name}; online: {', '.join(self.clients)}"})
            await self.broadcast({"t": "sys", "text": f"{name} joined"}, skip=name)
            while True:
                msg = json.loads(await chan.recv(reader, MAX_MSG + 512))
                if msg.get("t") == "msg" and isinstance(msg.get("text"), str) and 0 < len(msg["text"]) <= MAX_MSG:
                    await self.broadcast({"t": "msg", "from": name, "text": msg["text"], "ts": int(time.time())})
                elif msg.get("t") == "who":
                    await self._send(name, {"t": "sys", "text": "online: " + ", ".join(self.clients)})
        except (ChannelError, asyncio.IncompleteReadError, ConnectionError, json.JSONDecodeError) as e:
            log.info("connection %s closed: %s", name or peer, e)
        finally:
            if name and self.clients.pop(name, None):
                await self.broadcast({"t": "sys", "text": f"{name} left"})
            writer.close()


async def serve(host: str, port: int, identity: Identity) -> asyncio.AbstractServer:
    srv = ChatServer(identity)
    return await asyncio.start_server(srv.handle, host, port)


async def _main(args) -> None:
    ident = Identity.load_or_create(default_home(), "server")
    server = await serve(args.host, args.port, ident)
    log.info("listening on %s:%d  server fingerprint: %s", args.host, args.port, ident.fingerprint)
    async with server:
        await server.serve_forever()


def main() -> None:
    ap = argparse.ArgumentParser(description="hpqchat server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9000)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    asyncio.run(_main(ap.parse_args()))


if __name__ == "__main__":
    main()
