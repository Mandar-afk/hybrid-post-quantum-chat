"""Long-term ML-DSA-65 identities and trust-on-first-use (TOFU) peer pinning."""
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path

import oqs

from . import SIG_ALG


def default_home() -> Path:
    return Path(os.environ.get("HPQCHAT_HOME", Path.home() / ".hpqchat"))


def fingerprint(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()


def sign(secret_key: bytes, message: bytes) -> bytes:
    with oqs.Signature(SIG_ALG, secret_key=secret_key) as s:
        return s.sign(message)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        with oqs.Signature(SIG_ALG) as v:
            return bool(v.verify(message, signature, public_key))
    except Exception:
        return False


@dataclass
class Identity:
    public_key: bytes
    secret_key: bytes

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.public_key)

    @classmethod
    def generate(cls) -> "Identity":
        with oqs.Signature(SIG_ALG) as s:
            pk = s.generate_keypair()
            return cls(pk, s.export_secret_key())

    @classmethod
    def load_or_create(cls, home: Path, name: str) -> "Identity":
        home.mkdir(parents=True, exist_ok=True, mode=0o700)
        pk_path, sk_path = home / f"{name}.pk", home / f"{name}.sk"
        if pk_path.exists() and sk_path.exists():
            return cls(pk_path.read_bytes(), sk_path.read_bytes())
        ident = cls.generate()
        pk_path.write_bytes(ident.public_key)
        fd = os.open(sk_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(ident.secret_key)
        return ident


class PeerStore:
    """label -> pinned fingerprint. Returns 'new', 'match' or 'mismatch'."""

    def __init__(self, path: Path | None):
        self.path = path
        self._data: dict[str, str] = {}
        if path and path.exists():
            self._data = json.loads(path.read_text())

    def check(self, label: str, fp: str) -> str:
        pinned = self._data.get(label)
        if pinned is None:
            return "new"
        return "match" if pinned == fp else "mismatch"

    def trust(self, label: str, fp: str) -> None:
        self._data[label] = fp
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self._data, indent=2))
