import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const script = readFileSync(new URL("./stripe-sandbox-qualification.ps1", import.meta.url), "utf8");

test("PowerShell sandbox runner hides input, rejects live credentials and removes temporary key state", () => {
  assert.match(script, /Read-Host[^\r\n]*-AsSecureString/u);
  assert.ok(script.includes("^(?:sk|rk)_test_"));
  assert.match(script, /ZeroFreeBSTR/u);
  assert.match(script, /Remove-Item Env:\\STRIPE_SECRET_KEY/u);
  assert.match(script, /--test-reporter=tap/u);
  assert.match(script, /\^#\\s\+/u);
  assert.match(script, /test\/postgres-e2e\.mjs/u);
  assert.match(script, /besa-stripe-sandbox-progress-v1/u);
  assert.match(script, /Get-JsonResultLine \$e2eResult\.Output/u);
  assert.match(script, /param\(\[switch\]\$ManagedPayments\)/u);
  assert.match(script, /if \(\$ManagedPayments\) \{ \$qualificationArgs \+= '--managed-payments' \}/u);
  assert.match(script, /--use-system-ca/u);
  assert.match(script, /NODE_OPTIONS/u);
  assert.match(script, /stripe-network-preflight/u);
  assert.match(script, /\$currentStep 'FAIL' \$failureReasonCode/u);
  assert.match(script, /STRIPE_SANDBOX_E2E_FAILED/u);
  assert.doesNotMatch(script, /[^\x00-\x7f]/u);
  assert.doesNotMatch(script, /sk_live_[A-Za-z0-9]+|rk_live_[A-Za-z0-9]+|sk_test_[A-Za-z0-9]{12,}/u);
});
