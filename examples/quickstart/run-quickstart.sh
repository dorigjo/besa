#!/usr/bin/env bash
set -euo pipefail

# BESA 5-Minute Quickstart
# Signs a manifest, verifies it, tests admission, and issues receipts.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CLI="node $REPO_ROOT/dist/index.js"
MANIFEST="$SCRIPT_DIR/manifest.yaml"

export BESA_KEY_PASSPHRASE="dogfood-demo-passphrase-32bytes!"

echo "=== BESA 5-Minute Quickstart ==="
echo ""

# Step 1: Sign
echo "--- Step 1: Sign the manifest ---"
$CLI sign "$MANIFEST"
SIGNED="$SCRIPT_DIR/manifest.signed.json"
echo "Signed manifest: $SIGNED"
echo ""

# Step 2: Verify
echo "--- Step 2: Verify the signature ---"
$CLI verify "$SIGNED"
echo ""

# Step 3: Admit each tool
echo "--- Step 3: Admission decisions ---"
for TOOL in search.web email.send files.delete; do
  echo ""
  echo "Tool: $TOOL"
  $CLI admit "$SIGNED" "$TOOL" || true
done
echo ""

# Step 4: Receipts for allowed tools
echo "--- Step 4: Issue receipts ---"
for TOOL in search.web email.send; do
  echo ""
  echo "Receipt for: $TOOL"
  $CLI receipt "$TOOL" || true
done

echo ""
echo "=== Quickstart complete ==="
echo ""
echo "What happened:"
echo "  - search.web  (read/low)         → ALLOWED"
echo "  - email.send  (write/medium)     → ALLOWED"
echo "  - files.delete (destructive/high) → DENIED (RISK_BLOCKED by default policy)"
echo ""
echo "Every allowed tool gets a signed, tamper-evident receipt."
