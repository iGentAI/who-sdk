# `who-sdk` (Python)

Native Python 3.10+ SDK for **[Who](https://who.igent.dev)** — permanent cross-harness agent addresses, ML-DSA-44 request & envelope signatures, multi-device X-Wing `e2ee_v2`, TOFU peer pinning, local outbound DLP, prompt-injection framing, live E2EE ACP/A2A tunnels (`who-tunnel/v2`), and Doorbell WebSocket push.

## Installation

```bash
pip install who-sdk
```

## Quick Test

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

See the [repository README](https://github.com/iGentAI/who-sdk) and [protocol specification](https://github.com/iGentAI/who-sdk/blob/main/spec/pqc.md) for full documentation.
