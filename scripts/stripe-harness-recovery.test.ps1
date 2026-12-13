$ErrorActionPreference = 'Stop'
foreach ($file in @('stripe-sandbox-qualification.ps1', 'stripe-harness-recovery.ps1', 'stripe-credential-manager.ps1', 'remove-stripe-sandbox-credential.ps1')) {
  $parseErrors = $null
  [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $file), [ref]$null, [ref]$parseErrors) | Out-Null
  if ($parseErrors.Count -gt 0) { throw "Windows PowerShell 5.1 parse failed: $file" }
}
. (Join-Path $PSScriptRoot 'stripe-harness-recovery.ps1')
$shortContainerId = '0123456789ab'
$fullContainerId = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
if (-not (Test-StripeHarnessContainerIdMatch -ListedId $shortContainerId -InspectedId $fullContainerId) -or
    (Test-StripeHarnessContainerIdMatch -ListedId $shortContainerId -InspectedId ('f' + $fullContainerId.Substring(1))) -or
    (Test-StripeHarnessContainerIdMatch -ListedId 'not-a-container' -InspectedId $fullContainerId)) {
  throw 'Docker short-ID recovery regression'
}
$recoverySource = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'stripe-harness-recovery.ps1') -Raw
if (-not $recoverySource.Contains('{{.Id}}|') -or
    $recoverySource -notmatch 'Test-StripeHarnessContainerIdMatch') { throw 'Docker canonical-ID inspection regression' }
$now = [DateTimeOffset]::UtcNow
$old = $now.AddMinutes(-30)
$tests = @(
  @{ Name = 'old owned container with dead owner is recoverable'; Expected = 1; Containers = @([pscustomobject]@{ Id='a'; Name='besa-stripe-qual-1234-0123456789'; Purpose='stripe-sandbox-qualification'; Created=$old }); Processes=@() },
  @{ Name = 'active owner protects container'; Expected = 0; Containers = @([pscustomobject]@{ Id='a'; Name='besa-stripe-qual-1234-0123456789'; Purpose='stripe-sandbox-qualification'; Created=$old }); Processes=@([pscustomobject]@{ ProcessId=1234; CommandLine='node stripe-sandbox-e2e.mjs' }) },
  @{ Name = 'reused process id does not protect an orphan'; Expected = 1; Containers = @([pscustomobject]@{ Id='a'; Name='besa-stripe-qual-1234-0123456789'; Purpose='stripe-sandbox-qualification'; Created=$old }); Processes=@([pscustomobject]@{ ProcessId=1234; CommandLine='unrelated.exe' }) },
  @{ Name = 'unrelated container is never selected'; Expected = 0; Containers = @([pscustomobject]@{ Id='a'; Name='postgres-other'; Purpose='stripe-sandbox-qualification'; Created=$old }); Processes=@() },
  @{ Name = 'wrong purpose label is never selected'; Expected = 0; Containers = @([pscustomobject]@{ Id='a'; Name='besa-stripe-qual-1234-0123456789'; Purpose='other'; Created=$old }); Processes=@() },
  @{ Name = 'recent container is retained'; Expected = 0; Containers = @([pscustomobject]@{ Id='a'; Name='besa-stripe-qual-1234-0123456789'; Purpose='stripe-sandbox-qualification'; Created=$now.AddMinutes(-2) }); Processes=@() }
)
foreach ($testCase in $tests) {
  $plan = Get-StripeHarnessRecoveryPlan -Containers $testCase.Containers -Processes $testCase.Processes -ProcessInventoryComplete -Now $now
  if ($plan.Containers.Count -ne $testCase.Expected) { throw "Recovery regression failed: $($testCase.Name)" }
}
try {
  Get-StripeHarnessRecoveryPlan -Containers $tests[0].Containers -Now $now | Out-Null
  throw 'Recovery accepted an unverified process inventory'
} catch {
  if ($_.Exception.Message -notmatch 'Process inventory was not verified') { throw }
}
try {
  Get-StripeHarnessProcessSnapshot -Query { throw 'injected provider details must not escape' } | Out-Null
  throw 'Recovery accepted a failed process inventory query'
} catch {
  if ($_.Exception.Message -notmatch '^Windows process inventory failed; resource recovery aborted$') { throw }
}
. (Join-Path $PSScriptRoot 'stripe-credential-manager.ps1')
$qualificationScript = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'stripe-sandbox-qualification.ps1') -Raw
if ($qualificationScript -notmatch '\$credentialTarget\s*=\s*''BESA/StripeSandboxQualification''' -or
    $qualificationScript -notmatch '::Read\(\$credentialTarget\)' -or
    $qualificationScript -notmatch '::Write\(\$credentialTarget, \$candidate\)') { throw 'Credential target call-site regression' }
$removeScript = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'remove-stripe-sandbox-credential.ps1') -Raw
if ($removeScript -notmatch "::Delete\('BESA/StripeSandboxQualification'\)") { throw 'Credential removal target regression' }
$testTarget = 'BESA/StripeQualificationRegression'
$syntheticTestKey = 'sk_test_reference_only_12345678'
$readBack = $null
try {
  [BesaStripeCredentialManager]::Delete($testTarget)
  [BesaStripeCredentialManager]::Write($testTarget, $syntheticTestKey)
  $readBack = [BesaStripeCredentialManager]::Read($testTarget)
  if ($readBack -cne $syntheticTestKey) { throw 'Credential Manager synthetic round-trip failed' }
} finally {
  $readBack = $null
  [BesaStripeCredentialManager]::Delete($testTarget)
}
Write-Output 'PASS: 6 recovery policy cases; process-inventory fail-closed checks; Docker short-ID binding; Windows Credential Manager synthetic write/read/delete round-trip passed.'
