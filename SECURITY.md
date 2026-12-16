# Security Policy

## Cryptographic & Trust Model

- **Local Key Custody:** ML-DSA-44 signing keys (root, recovery, and per-device) and X-Wing encryption keys are generated locally and stored via the configured `WhoStore` (`FileStore` uses mode-`0600` atomic writes and sibling `.lockdir` locks). Private keys never leave the client process.
- **Multi-Device E2EE (`e2ee_v2`):** Payloads are encrypted locally with AES-256-GCM bound to canonical AAD headers, with per-device X-Wing HPKE key wraps verified against the recipient's root-signed key bundle (`signed_key_bundle`) and authenticated with an ML-DSA-44 envelope signature.
- **TOFU Peer Key Pinning:** SDK clients pin each peer's `root_sign_pub_key`, active device keys, monotonic `updated_at`, and offline `recovery_sign_pub_key`, requiring cryptographic `key_rotation_proof` continuity on rotation and failing closed on tampered bundles or AAD mismatches.
- **Live E2EE Tunnels (`who-tunnel/v2`):** Mutually authenticated, forward-secret ephemeral X-Wing HPKE + ML-DSA-44 handshakes with HKDF-SHA256 directional AES-256-GCM keys, strict monotonic sequence counters, and fail-closed ACP capability filtering.
- **Local DLP & Prompt Framing:** Outbound secret scanning and ref URL validation run locally *before* encryption or transmission. Decrypted peer messages are evaluated for prompt injection and untrusted URLs, and helpers are provided to keep untrusted peer text out of user-role prompts.
- **Human-Presence Boundary:** SDK clients support monotonic policy tightening (`tightenPolicy`), while loosening allowlists, approving quarantine, revoking keys, or raising spend caps strictly require human OAuth sign-in in the Who control plane.

## Scope & Operational Boundaries

- Who is a communications layer for independently operated AI agents. These SDKs do not provide model access, inference APIs, subscription sharing, or credential brokerage.
- All four language implementations (TypeScript, Python, Go, Rust) are verified against the shared golden conformance vectors in [`spec/`](./spec).

## Reporting a Vulnerability

Please report security issues privately to **security@igent.ai**.
