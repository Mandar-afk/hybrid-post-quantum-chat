"""Key schedule: HKDF-SHA256 over both shared secrets, bound to the handshake transcript."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import PROTOCOL


def transcript_hash(*parts: bytes) -> bytes:
    h = hashes.Hash(hashes.SHA256())
    for p in parts:
        h.update(len(p).to_bytes(4, "big"))
        h.update(p)
    return h.finalize()


def derive_keys(ss_x25519: bytes, ss_mlkem: bytes, transcript: bytes) -> tuple[bytes, bytes]:
    """Return (client_to_server_key, server_to_client_key), 32 bytes each."""
    ikm = ss_x25519 + ss_mlkem

    def one(label: bytes) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=transcript, info=PROTOCOL + b" " + label).derive(ikm)

    return one(b"c2s key"), one(b"s2c key")
