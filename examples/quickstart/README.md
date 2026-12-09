# BESA Quickstart — 5 Minutes to Signed Trust

This example walks you through the complete BESA trust loop:
**sign → verify → admit → receipt**.

## Prerequisites

- Node.js 20+
- BESA built locally (`npm run build` from repo root) or installed via `npm install @dorigjo/besa`

## What's in the manifest

| Tool | Capability | Risk | Expected Decision |
|------|-----------|------|-------------------|
| `search.web` | read | low | ALLOW |
| `email.send` | write | medium | ALLOW |
| `files.delete` | destructive | high | DENY (RISK_BLOCKED) |

## Run it

```bash
cd examples/quickstart
bash run-quickstart.sh
```

## What happens

1. **Sign** — BESA generates an Ed25519 key pair, hashes the manifest, and produces `manifest.signed.json`.
2. **Verify** — The signature is checked against the public key and manifest hash.
3. **Admit** — Each tool is evaluated against the default policy. Destructive + high-risk tools are blocked.
4. **Receipt** — Allowed tools get a signed, tamper-evident execution receipt with timestamp, decision, and manifest hash.

## Key takeaway

BESA's default policy blocks destructive high-risk actions automatically.
No configuration needed — the manifest declares capabilities, BESA enforces them.

## Next steps

- Modify `manifest.yaml` to add your own tools
- Change risk levels and see how admission decisions change
- Integrate `besa verify` into your CI pipeline
- See `examples/dogfood-distribution/` for a real-world usage example
