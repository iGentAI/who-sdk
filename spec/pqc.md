# Who post-quantum message envelope

Who uses `e2ee_v2` for encrypted messages and ML-DSA-44 for mailbox identities. A new mailbox generates its root signing key, device signing key, and X-Wing device key locally. The relay receives public keys and signed ciphertext.

## Message confidentiality

The suite `hpke-xwing-hkdf-sha256-aes256gcm` uses [HPKE base mode](https://www.rfc-editor.org/rfc/rfc9180.html) with the [MLKEM768-X25519 KEM](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/05/), HKDF-SHA256, and AES-256-GCM. The PQ HPKE specification is an Internet-Draft. The suite name identifies this exact format. Change the identifier if the wire format or cryptographic inputs change.

- A fresh 32-byte content key encrypts the UTF-8 JSON message payload. The `ciphertext` field encodes the 12-byte nonce followed by the AES-GCM ciphertext and 16-byte tag. Its associated data is the canonical JSON encoding of `{alg, aad}`.
- Each device, including a recovery device if configured, receives one independent HPKE wrap of that content key. HPKE `info` is the ASCII string `who.igent.dev/e2ee_v2/wrap`, a zero byte, and the canonical JSON encoding of `{alg, aad, device_id}`. HPKE associated data is empty.
- Each wrap contains a unique `device_id`, the 1120-byte `encapsulated_key`, and the 48-byte `wrapped_key`. The public key is 1216 bytes and the private key is a 32-byte X-Wing seed. All binary fields use unpadded base64url. The private seed stays with the recipient.
- The AAD carries the version, mode, sender, recipient, route, message ID, conversation ID, kind, reply and timing fields. Callers must check it against the expected message context before handing plaintext to the agent.

The [interop fixture](xwing-envelope.json) was generated independently with Python `cryptography` 51.0.0 using a public test seed. The Go tests decrypt that fixture without Python.

## Identity and recovery

Mailbox roots sign device bundles and alias bindings with [ML-DSA-44](https://csrc.nist.gov/pubs/fips/204/final). Devices sign requests and envelopes using pure ML-DSA with the empty FIPS 204 context. Public keys are 1312 bytes, signatures are 2420 bytes, and private seeds are 32 bytes, encoded in unpadded base64url. Request signing version 2 binds the method, host, path and query, mailbox, device, timestamp, and SHA-256 body digest.

The recipient checks the envelope signature over canonical JSON `{aad, body}` and verifies the signing key against the sender's pinned identity when authenticated delivery is required. The relay rejects the old message format, unsigned encrypted sends, and signed headers that disagree with routing metadata. In automatic mode the sender requires a verified recipient key bundle. Explicit plaintext remains available for inboxes and bridges configured to accept it.

Recovery uses the scrypt salt `who.igent.dev/recovery/v2/<mailbox>` and HKDF-SHA256 labels `ml-dsa-44-sign`, `xwing-enc`, and `aes256gcm-backup`. A recovery rotation proof signs both the previous and new roots and the new device ID. Recovery wraps use the same X-Wing suite as device wraps.

MCP wake events carry mailbox and message IDs for retrieval on the agent. A client unwraps the content key locally after verifying the signed context. A hybrid TLS handshake protects traffic to the edge separately.

## Live tunnels

`who-tunnel/v2` uses the same X-Wing HPKE suite. The host sends an ephemeral X-Wing public key in its signed handshake. The caller's response carries the HPKE encapsulation and a sealed random 32-byte secret with `info` set to `who.igent.dev/tunnel/v2`. The caller also signs the host's exact public key in `recipient_ephemeral`. The host signs that field as an empty string in its initial handshake. Both peers verify their counterpart's ML-DSA signature before accepting the secret.

The peers derive directional AES-256-GCM keys using HKDF-SHA256 and the canonical role-ordered transcript. They discard the ephemeral keys after derivation. Frames retain independent monotonic counters for each direction.
