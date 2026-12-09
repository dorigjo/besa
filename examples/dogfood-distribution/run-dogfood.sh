#!/usr/bin/env bash
# Dogfooding demo: BESA protecting its own distribution actions.
# Demonstrates the full sign → verify → admit → receipt flow
# on a manifest that models the Distribution OS itself.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BESA="node $ROOT/dist/index.js"
MANIFEST="$SCRIPT_DIR/manifest.yaml"
SIGNED="$SCRIPT_DIR/manifest.signed.json"

export BESA_KEY_PASSPHRASE="dogfood-demo-passphrase-32bytes!"

echo "=== BESA Dogfooding: Distribution OS Trust Flow ==="
echo ""

echo "1. Signing distribution manifest..."
$BESA sign "$MANIFEST"
echo "   ✓ Manifest signed → $SIGNED"
echo ""

echo "2. Verifying signed manifest..."
$BESA verify "$SIGNED"
echo "   ✓ Signature verified"
echo ""

echo "3. Admission decisions for each tool:"
echo ""

echo "   3a. distribution.read-progress (read/low) — should ALLOW:"
$BESA admit "$SIGNED" distribution.read-progress || true
echo ""

echo "   3b. distribution.update-evidence (write/medium) — should ALLOW:"
$BESA admit "$SIGNED" distribution.update-evidence || true
echo ""

echo "   3c. distribution.send-outbound (write/high) — admission decision:"
$BESA admit "$SIGNED" distribution.send-outbound || true
echo ""

echo "   3d. distribution.delete-evidence (destructive/high) — admission decision:"
$BESA admit "$SIGNED" distribution.delete-evidence || true
echo ""

echo "4. Issuing receipts for allowed actions:"
echo ""

echo "   4a. Receipt for distribution.read-progress:"
$BESA receipt distribution.read-progress || true
echo ""

echo "   4b. Receipt for distribution.update-evidence:"
$BESA receipt distribution.update-evidence || true
echo ""

echo "=== Dogfooding complete ==="
echo ""
echo "This demonstrates that BESA can protect its own distribution"
echo "system's consequential actions: outbound comms, publications,"
echo "evidence updates, and destructive deletions all go through"
echo "the sign → verify → admit → receipt trust loop."
