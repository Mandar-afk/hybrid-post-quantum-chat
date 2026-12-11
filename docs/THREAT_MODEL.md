# Threat model

| Attacker | v1 (legacy) | v2 |
|---|---|---|
| Passive eavesdropper | Safe unless both RSA and Kyber break | Safe unless both X25519 and ML-KEM break |
| "Harvest now, decrypt later" quantum attacker | Safe (Kyber half) | Safe (ML-KEM half) |
| **Active man-in-the-middle** | **Broken: keys unauthenticated** (`attacks/run_legacy_demo.sh`) | Detected: ML-DSA signature over the transcript plus TOFU pinning |
| Server impersonation after first contact | Not detected | Detected (pinned fingerprint mismatch aborts the connection) |
| Replay / reorder / drop of records | Not handled | Rejected (strict sequence numbers) |
| Malformed or oversized frames | Memory DoS and partial-read bug | Length caps, `readexactly`, handshake timeout |
| Stolen long-term identity key | n/a | Attacker can impersonate that peer in future sessions. Past sessions stay safe (ephemeral keys) |

## Known limitations (be honest about these in interviews)

1. **Trust on first use.** The first connection to a server is only as safe as the fingerprint you verify out of band.
2. **Hop-by-hop, not end-to-end.** The server decrypts and re-encrypts every message, so a compromised server reads everything.
3. Identity secret keys are stored unencrypted (file mode 0600).
4. No rate limiting, no persistent history, no key rotation or ratcheting inside a session.
5. Python cannot guarantee constant-time behaviour or memory zeroization; this is a demo, not audited software.
