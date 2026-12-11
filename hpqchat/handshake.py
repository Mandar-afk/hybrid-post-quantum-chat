"""
Hybrid authenticated handshake (1-RTT + confirmation).

  C -> S  ClientHello : [PROTOCOL, c_x25519_pub, c_mlkem_pk, nonce_c]
  S -> C  ServerHello : [body, sig_s]   body = [PROTOCOL, s_x25519_pub, mlkem_ct, nonce_s, s_id_pk]
                        sig_s = ML-DSA-65 over H(ClientHello, body)
  both    keys = HKDF(x25519_ss || mlkem_ss, salt = H(ClientHello, ServerHello))
  C -> S  ClientFinish: AES-GCM sealed [c_id_pk, sig_c], sig_c over H(ClientHello, ServerHello)
  S -> C  sealed b"OK"  (key confirmation)

Both shared secrets feed the KDF, so the session key is safe if EITHER X25519 or ML-KEM holds.
Ephemeral keys per session give forward secrecy. Identities are authenticated with ML-DSA + TOFU pinning.
"""
import asyncio
import os
from collections.abc import Callable

import oqs
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from . import KEM_ALG, PROTOCOL
from .channel import ChannelError, SecureChannel
from .framing import FramingError, pack_fields, recv_frame, send_frame, unpack_fields
from .identity import Identity, PeerStore, fingerprint, sign, verify
from .kdf import derive_keys, transcript_hash

HANDSHAKE_TIMEOUT = 10.0
MAX_HS_FRAME = 16 * 1024
SERVER_CTX = b"HPQC2 server auth\x00"
CLIENT_CTX = b"HPQC2 client auth\x00"


class HandshakeError(Exception):
    pass


def _kem_sizes() -> tuple[int, int]:
    with oqs.KeyEncapsulation(KEM_ALG) as k:
        return int(k.details["length_public_key"]), int(k.details["length_ciphertext"])


def _x25519_shared(priv: X25519PrivateKey, peer_pub: bytes) -> bytes:
    if len(peer_pub) != 32:
        raise HandshakeError("bad X25519 public key length")
    try:
        return priv.exchange(X25519PublicKey.from_public_bytes(peer_pub))
    except ValueError as e:
        raise HandshakeError("invalid X25519 exchange") from e


async def client_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    identity: Identity,
    peers: PeerStore,
    label: str,
    on_new_peer: Callable[[str], bool] = lambda fp: False,
) -> tuple[SecureChannel, str]:
    """Returns (channel, server_fingerprint). Raises HandshakeError on any failure."""
    try:
        return await asyncio.wait_for(_client(reader, writer, identity, peers, label, on_new_peer), HANDSHAKE_TIMEOUT)
    except (FramingError, ChannelError, asyncio.TimeoutError, ValueError) as e:
        raise HandshakeError(f"handshake failed: {e!r}") from e


async def _client(reader, writer, identity, peers, label, on_new_peer):
    _, kem_ct_len = _kem_sizes()
    x_priv = X25519PrivateKey.generate()
    with oqs.KeyEncapsulation(KEM_ALG) as kem:
        kem_pk = kem.generate_keypair()
        ch = pack_fields([PROTOCOL, x_priv.public_key().public_bytes_raw(), kem_pk, os.urandom(32)])
        await send_frame(writer, ch)

        sh_frame = await recv_frame(reader, MAX_HS_FRAME)
        body, sig_s = unpack_fields(sh_frame, 2)
        proto, s_x_pub, kem_ct, _nonce_s, s_id_pk = unpack_fields(body, 5)
        if proto != PROTOCOL:
            raise HandshakeError("protocol/version mismatch")
        if len(kem_ct) != kem_ct_len:
            raise HandshakeError("bad ML-KEM ciphertext length")
        if not verify(s_id_pk, SERVER_CTX + transcript_hash(ch, body), sig_s):
            raise HandshakeError("server signature invalid (tampering or impersonation)")

        fp = fingerprint(s_id_pk)
        status = peers.check(label, fp)
        if status == "mismatch":
            raise HandshakeError(f"SERVER IDENTITY CHANGED for {label}; possible MITM. got {fp}")
        if status == "new":
            if not on_new_peer(fp):
                raise HandshakeError(f"unknown server {label} (fingerprint {fp}) not trusted")
            peers.trust(label, fp)

        ss_k = kem.decap_secret(kem_ct)
    ss_x = _x25519_shared(x_priv, s_x_pub)
    th = transcript_hash(ch, sh_frame)
    c2s, s2c = derive_keys(ss_x, ss_k, th)
    chan = SecureChannel(send_key=c2s, recv_key=s2c, is_client=True)

    sig_c = sign(identity.secret_key, CLIENT_CTX + th)
    await chan.send(writer, pack_fields([identity.public_key, sig_c]))
    if await chan.recv(reader, MAX_HS_FRAME) != b"OK":
        raise HandshakeError("bad key confirmation")
    return chan, fp


async def server_handshake(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, identity: Identity
) -> tuple[SecureChannel, str]:
    """Returns (channel, client_fingerprint). Raises HandshakeError on any failure."""
    try:
        return await asyncio.wait_for(_server(reader, writer, identity), HANDSHAKE_TIMEOUT)
    except (FramingError, ChannelError, asyncio.TimeoutError, ValueError) as e:
        raise HandshakeError(f"handshake failed: {e!r}") from e


async def _server(reader, writer, identity):
    kem_pk_len, _ = _kem_sizes()
    ch = await recv_frame(reader, MAX_HS_FRAME)
    proto, c_x_pub, c_kem_pk, _nonce_c = unpack_fields(ch, 4)
    if proto != PROTOCOL:
        raise HandshakeError("protocol/version mismatch")
    if len(c_kem_pk) != kem_pk_len:
        raise HandshakeError("bad ML-KEM public key length")

    x_priv = X25519PrivateKey.generate()
    with oqs.KeyEncapsulation(KEM_ALG) as kem:
        kem_ct, ss_k = kem.encap_secret(c_kem_pk)
    body = pack_fields([PROTOCOL, x_priv.public_key().public_bytes_raw(), kem_ct, os.urandom(32), identity.public_key])
    sig_s = sign(identity.secret_key, SERVER_CTX + transcript_hash(ch, body))
    sh_frame = pack_fields([body, sig_s])
    await send_frame(writer, sh_frame)

    ss_x = _x25519_shared(x_priv, c_x_pub)
    th = transcript_hash(ch, sh_frame)
    c2s, s2c = derive_keys(ss_x, ss_k, th)
    chan = SecureChannel(send_key=s2c, recv_key=c2s, is_client=False)

    c_id_pk, sig_c = unpack_fields(await chan.recv(reader, MAX_HS_FRAME), 2)
    if not verify(c_id_pk, CLIENT_CTX + th, sig_c):
        raise HandshakeError("client signature invalid")
    await chan.send(writer, b"OK")
    return chan, fingerprint(c_id_pk)
