# Protocol (HPQC2)

All frames are `uint32 length || payload`; length is capped (16 KiB during handshake, 1 MiB later). Fields inside a payload are `uint32 len || bytes`.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: ClientHello [PROTO, X25519 pub (eph), ML-KEM-768 pk (eph), nonce]
    Note over S: encapsulate to client's ML-KEM pk, generate eph X25519
    S->>C: ServerHello [body, sig_s]<br/>body = PROTO, X25519 pub, ML-KEM ct, nonce, server ML-DSA pk
    Note over C: verify sig_s over H(ClientHello, body); check pinned fingerprint (TOFU);<br/>decapsulate; derive keys
    C->>S: ClientFinish (AES-GCM sealed) [client ML-DSA pk, sig_c over H(ClientHello, ServerHello)]
    S->>C: OK (AES-GCM sealed, key confirmation)
    C->>S: chat records (sealed)
    S->>C: chat records (sealed)
```

## Key schedule

`ikm = x25519_shared || mlkem_shared`, `salt = SHA256(len-prefixed ClientHello, ServerHello)`,
`c2s_key = HKDF(ikm, salt, info="HPQC2 c2s key")`, `s2c_key = HKDF(ikm, salt, info="HPQC2 s2c key")`.

## Record layer

`record = seq(8 bytes) || AES-256-GCM(nonce = 0x00000000 || seq, aad = "HPQC2" || direction || seq)`.
Receiver requires `seq == expected` (no replays, drops or reordering), and each direction has its own key.

## Application messages (inside records, JSON)

client to server: `{"t":"hello","name":...}`, `{"t":"msg","text":...}`, `{"t":"who"}`.
server to client: `{"t":"msg","from":...,"text":...,"ts":...}`, `{"t":"sys","text":...}`, `{"t":"error","text":...}`.
