# BESA Dogfooding: Distribution OS

This example demonstrates BESA protecting its own distribution system's actions — the trust layer eating its own dogfood.

## What it models

The manifest defines 5 tools representing the Distribution OS's consequential actions:

| Tool | Capability | Risk | Purpose |
|------|-----------|------|---------|
| `distribution.send-outbound` | write | high | Outbound communications to prospects |
| `distribution.publish-content` | write | high | Public content publishing |
| `distribution.update-evidence` | write | medium | Evidence ledger updates |
| `distribution.delete-evidence` | destructive | high | Evidence deletion (blocked by policy) |
| `distribution.read-progress` | read | low | Progress metrics (always allowed) |

## Run

```bash
npm run build
bash examples/dogfood-distribution/run-dogfood.sh
```

## Expected behavior

1. **Sign** — manifest is signed with Ed25519
2. **Verify** — signature validates against trusted public key
3. **Admit** — read/write tools are allowed; destructive+high-risk is **denied** (`RISK_BLOCKED`)
4. **Receipt** — signed, tamper-evident receipts are issued for allowed actions

The key insight: `distribution.delete-evidence` is correctly blocked because BESA's default policy denies destructive high-risk tools. An agent cannot authorize its own destructive actions without explicit policy override.
