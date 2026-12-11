# hpqchat: Hybrid Post-Quantum Chat

A small, readable, tested demo of how to build an authenticated **hybrid post-quantum** secure channel and a multi-user chat on top of it.

| Layer | Primitive | Why |
|---|---|---|
| Key agreement (classical) | X25519 | Fast, ephemeral, well understood |
| Key agreement (post-quantum) | ML-KEM-768 (FIPS 203, formerly Kyber) | Protects recorded traffic against a future quantum computer |
| Combiner | HKDF-SHA256 over both secrets + transcript hash | Session key is safe if EITHER primitive holds |
| Authentication | ML-DSA-65 (FIPS 204) signatures + TOFU key pinning | Stops man-in-the-middle attacks |
| Record layer | AES-256-GCM, counter nonces, strict sequence numbers | Confidentiality, integrity, replay protection |

> **Educational project, not audited.** See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what it does and does not protect against.

## Why v2?

v1 (kept in [`legacy/`](legacy)) used RSA + Kyber but never authenticated the public keys, so an active attacker could read and rewrite
every message. `attacks/run_legacy_demo.sh` shows that attack working. v2 fixes the protocol and turns the demo into a real chat.
See [docs/PROTOCOL.md](docs/PROTOCOL.md) and [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Install (Linux, Python 3.10+)

```bash
sudo apt install build-essential cmake ninja-build libssl-dev git   # Debian/Ubuntu; Fedora: sudo dnf install gcc gcc-c++ cmake ninja-build openssl-devel git
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python -c "import oqs; print(oqs.oqs_version(), 'ML-KEM-768' in oqs.get_enabled_kem_mechanisms())"
```

`liboqs-python` compiles the native liboqs library **the first time you `import oqs`**; this needs git, cmake and network access and can take several minutes.
Exact tested versions are in `requirements.lock.txt`.

## Run

```bash
hpqchat-server --port 9000                      # prints the server fingerprint
hpqchat-client --port 9000 --name alice         # asks you to trust the fingerprint on first connect
```

Two clients on one machine need different identities: `HPQCHAT_HOME=/tmp/bob hpqchat-client --name bob`.
Commands inside the client: `/who`, `/quit`. State (keys, pinned servers) lives in `~/.hpqchat` (override with `HPQCHAT_HOME`).

## Test, attack, benchmark

```bash
pytest -q                                # 16 tests incl. tamper, replay, impersonation, garbage input
bash attacks/run_legacy_demo.sh          # MITM against the ORIGINAL protocol: reads and rewrites messages
python bench/bench.py                    # RSA vs X25519 vs ML-KEM, ML-DSA, handshake time
```

## Layout

```
hpqchat/    framing.py kdf.py channel.py identity.py handshake.py server.py client.py
tests/      unit + integration tests
attacks/    MITM demo against legacy v1
bench/      benchmarks
legacy/     original v1 code (intentionally insecure, kept for the attack demo)
docs/       PROTOCOL.md THREAT_MODEL.md BENCHMARKS.md
```

## License
MIT
