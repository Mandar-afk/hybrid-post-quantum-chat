"""Micro-benchmarks: RSA-2048 vs X25519 vs ML-KEM, ML-DSA-65, and handshake wire size. Prints Markdown."""
import asyncio
import statistics
import time

import oqs
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

N = 50
OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def t(fn, n=N):
    xs = []
    for _ in range(n):
        s = time.perf_counter(); fn(); xs.append((time.perf_counter() - s) * 1000)
    return statistics.median(xs)


def main():
    rows = []
    rsa_k = rsa.generate_private_key(65537, 2048)
    ct = rsa_k.public_key().encrypt(b"k" * 32, OAEP)
    rows.append(("RSA-2048", t(lambda: rsa.generate_private_key(65537, 2048), 5), t(lambda: rsa_k.public_key().encrypt(b"k" * 32, OAEP)),
                 t(lambda: rsa_k.decrypt(ct, OAEP)), 294, 256))
    a, b = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    rows.append(("X25519", t(X25519PrivateKey.generate), t(lambda: X25519PrivateKey.generate().exchange(b.public_key())),
                 t(lambda: a.exchange(b.public_key())), 32, 32))
    for alg in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        with oqs.KeyEncapsulation(alg) as s:
            pk = s.generate_keypair()
            with oqs.KeyEncapsulation(alg) as c:
                ct2, _ = c.encap_secret(pk)
                kg = t(lambda: oqs.KeyEncapsulation(alg).generate_keypair())
                en = t(lambda: oqs.KeyEncapsulation(alg).encap_secret(pk))
            de = t(lambda: s.decap_secret(ct2))
            rows.append((alg, kg, en, de, len(pk), len(ct2)))
    print("| Primitive | keygen ms | encrypt/encap ms | decrypt/decap ms | public key B | ciphertext B |")
    print("|---|---|---|---|---|---|")
    for n, k, e, d, pkb, ctb in rows:
        print(f"| {n} | {k:.3f} | {e:.3f} | {d:.3f} | {pkb} | {ctb} |")
    with oqs.Signature("ML-DSA-65") as s:
        pk = s.generate_keypair(); sig = s.sign(b"m" * 64)
        with oqs.Signature("ML-DSA-65") as v:
            print(f"\nML-DSA-65: sign {t(lambda: s.sign(b'm' * 64)):.3f} ms, verify {t(lambda: v.verify(b'm' * 64, sig, pk)):.3f} ms, pk {len(pk)} B, sig {len(sig)} B")

    from hpqchat.handshake import client_handshake, server_handshake
    from hpqchat.identity import Identity, PeerStore

    async def hs():
        si, ci = Identity.generate(), Identity.generate()

        async def h(r, w):
            await server_handshake(r, w, si)
            await asyncio.sleep(0.05); w.close()

        srv = await asyncio.start_server(h, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        times = []
        for _ in range(10):
            s0 = time.perf_counter()
            r, w = await asyncio.open_connection("127.0.0.1", port)
            await client_handshake(r, w, ci, PeerStore(None), "b", lambda fp: True)
            times.append((time.perf_counter() - s0) * 1000)
            w.close()
        srv.close()
        return statistics.median(times)

    print(f"\nFull v2 handshake over loopback (median of 10): {asyncio.run(hs()):.2f} ms")


if __name__ == "__main__":
    main()
