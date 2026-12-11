"""Interactive chat client (stdin/stdout)."""
import argparse
import asyncio
import json
import sys

from .channel import ChannelError
from .handshake import HandshakeError, client_handshake
from .identity import Identity, PeerStore, default_home


async def connect(host, port, name, identity, peers, on_new_peer):
    reader, writer = await asyncio.open_connection(host, port)
    try:
        chan, fp = await client_handshake(reader, writer, identity, peers, f"{host}:{port}", on_new_peer)
        await chan.send(writer, json.dumps({"t": "hello", "name": name}).encode())
    except BaseException:
        writer.close()
        raise
    return reader, writer, chan, fp


async def _receiver(reader, chan) -> None:
    try:
        while True:
            m = json.loads(await chan.recv(reader))
            if m["t"] == "msg":
                print(f"<{m['from']}> {m['text']}")
            else:
                print(f"* {m.get('text', '')}")
    except (ChannelError, asyncio.IncompleteReadError, ConnectionError):
        print("* disconnected")


async def _main(args) -> int:
    home = default_home()
    identity = Identity.load_or_create(home, "client")
    peers = PeerStore(home / "known_servers.json")

    def on_new(fp: str) -> bool:
        if args.trust_new:
            return True
        return input(f"New server fingerprint:\n  {fp}\nTrust it? [y/N] ").strip().lower() == "y"

    try:
        reader, writer, chan, _ = await connect(args.host, args.port, args.name, identity, peers, on_new)
    except HandshakeError as e:
        print(f"REFUSING TO CONNECT: {e}", file=sys.stderr)
        return 1
    print("connected. type messages; /who, /quit")
    rx = asyncio.create_task(_receiver(reader, chan))
    loop = asyncio.get_running_loop()
    while not rx.done():
        line = await loop.run_in_executor(None, sys.stdin.readline)
        if not line or line.strip() == "/quit":
            break
        if line.strip() == "/who":
            await chan.send(writer, json.dumps({"t": "who"}).encode())
        elif line.strip():
            await chan.send(writer, json.dumps({"t": "msg", "text": line.strip()}).encode())
    writer.close()
    rx.cancel()
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(description="hpqchat client")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--name", required=True)
    ap.add_argument("--trust-new", action="store_true", help="pin unknown servers without asking (TOFU)")
    sys.exit(asyncio.run(_main(ap.parse_args())))


if __name__ == "__main__":
    main()
