import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const script = readFileSync(new URL("./stripe-sandbox-qualification.ps1", import.meta.url), "utf8");

test("SDK build must succeed before the PostgreSQL qualification", () => {
  const build = script.indexOf("$sdkBuild = Invoke-CapturedNative $npm @('run', 'build')");
  const postgres = script.indexOf("Write-Step 'commercial-postgres-e2e' 'START'");
  assert.ok(build >= 0 && postgres > build);
  assert.match(script.slice(build, postgres), /if \(\$sdkBuild\.ExitCode -ne 0\) \{ throw/u);
});

test("PowerShell sandbox runner hides input, rejects live credentials and removes temporary key state", () => {
  assert.match(script, /Read-Host[^\r\n]*-AsSecureString/u);
  assert.ok(script.includes("^(?:sk|rk)_test_"));
  assert.match(script, /ZeroFreeBSTR/u);
  assert.match(script, /Remove-Item Env:\\STRIPE_SECRET_KEY/u);
  assert.match(script, /--test-reporter=tap/u);
  assert.match(script, /\^#\\s\+/u);
  assert.match(script, /test\/postgres-e2e\.mjs/u);
  assert.match(script, /besa-commercial-postgres-e2e-v1/u);
  assert.match(script, /besa-commercial-postgres-e2e-cleanup-v1/u);
  assert.match(script, /POSTGRES_FAILURE_DIAGNOSTIC_MISSING/u);
  assert.match(script, /inspect redacted phase diagnostics above/u);
  assert.match(script, /besa-stripe-sandbox-progress-v1/u);
  assert.match(script, /Get-JsonResultLine \$e2eResult\.Output/u);
  assert.match(script, /param\(\[switch\]\$ManagedPayments, \[switch\]\$SaveCredential, \[switch\]\$PreflightOnly\)/u);
  assert.match(script, /if \(\$PreflightOnly\)/u);
  assert.match(script, /\[switch\]\$SaveCredential/u);
  assert.match(script, /BesaStripeCredentialManager\]::Read/u);
  assert.match(script, /BesaStripeCredentialManager\]::Write/u);
  assert.match(script, /\$credentialTarget = 'BESA\/StripeSandboxQualification'/u);
  assert.match(script, /::Read\(\$credentialTarget\)/u);
  assert.match(script, /::Write\(\$credentialTarget, \$candidate\)/u);
  assert.match(script, /if \(\$secret\) \{ \$secret\.Dispose\(\); \$secret = \$null \}/u);
  assert.match(script, /if \(\$pointer -ne \[IntPtr\]::Zero\) \{\s*\[Runtime\.InteropServices\.Marshal\]::ZeroFreeBSTR\(\$pointer\)/u);
  assert.doesNotMatch(script, /\$script:StripeQualificationCredentialTarget/u);
  assert.match(script, /Local\\BesaStripeSandboxQualification/u);
  assert.match(script, /Invoke-StripeHarnessResourceRecovery/u);
  assert.match(script, /Windows PowerShell recovery tests/u);
  assert.match(script, /PASS: 19 recovery policy cases; eight redacted recovery diagnostic classifications; process-inventory fail-closed checks/u);
  assert.match(script, /if \(\$ManagedPayments\) \{ \$qualificationArgs \+= '--managed-payments' \}/u);
  assert.match(script, /--use-system-ca/u);
  assert.match(script, /NODE_OPTIONS/u);
  assert.match(script, /stripe-network-preflight/u);
  assert.match(script, /\$currentStep 'FAIL' \$failureReasonCode/u);
  assert.match(script, /STRIPE_SANDBOX_E2E_FAILED/u);
  assert.doesNotMatch(script, /[^\x00-\x7f]/u);
  assert.doesNotMatch(script, /sk_live_[A-Za-z0-9]+|rk_live_[A-Za-z0-9]+|sk_test_[A-Za-z0-9]{12,}/u);
});

test("resource recovery considers only exact harness-owned resources after a complete dead-owner inventory", () => {
  const recovery = readFileSync(new URL("./stripe-harness-recovery.ps1", import.meta.url), "utf8");
  assert.match(recovery, /com\.dorigjo\.besa\.purpose=stripe-sandbox-qualification/u);
  assert.match(recovery, /besa-stripe-qual-\(\\d\+\)-\[a-f0-9\]\{10\}/u);
  assert.match(recovery, /MinimumAgeMinutes = 0/u);
  assert.match(recovery, /if \(\$active\.Count -gt 0\) \{ throw/u);
  assert.match(recovery, /besa-stripe-qualification-\(\\d\+\)-\[A-Za-z0-9\]\{6\}/u);
  assert.match(recovery, /OwnerProcessPresent/u);
  assert.match(recovery, /stripe-sandbox-e2e\\\.mjs/u);
  assert.match(recovery, /ReparsePoint/u);
  assert.match(recovery, /active Stripe qualification process was detected/u);
  assert.match(recovery, /@\('rm', '--force', '--volumes'/u);
  assert.doesNotMatch(recovery, /Stop-Process/u);
});

test("credential persistence is Windows Credential Manager only and opt-in for writes", () => {
  const manager = readFileSync(new URL("./stripe-credential-manager.ps1", import.meta.url), "utf8");
  assert.match(manager, /CredReadW/u);
  assert.match(manager, /CredWriteW/u);
  assert.match(manager, /CredFree/u);
  assert.match(manager, /Marshal\.WriteByte/u);
  assert.doesNotMatch(manager, /WriteAllText|Set-Content|Out-File/u);
  const remove = readFileSync(new URL("./remove-stripe-sandbox-credential.ps1", import.meta.url), "utf8");
  assert.match(remove, /BesaStripeCredentialManager\]::Delete/u);
  assert.match(remove, /BESA\/StripeSandboxQualification/u);
  assert.match(remove, /Windows PowerShell 5\.1/u);
});
