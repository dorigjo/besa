$ErrorActionPreference = 'Stop'
foreach ($file in @('stripe-sandbox-qualification.ps1', 'stripe-harness-recovery.ps1', 'stripe-credential-manager.ps1', 'remove-stripe-sandbox-credential.ps1')) {
  $parseErrors = $null
  [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $file), [ref]$null, [ref]$parseErrors) | Out-Null
  if ($parseErrors.Count -gt 0) { throw "Windows PowerShell 5.1 parse failed: $file" }
}
. (Join-Path $PSScriptRoot 'stripe-harness-recovery.ps1')
$recoveryDiagnostics = @(
  @{ Message = 'An active Stripe qualification process was detected; recovery will not touch its resources'; Expected = 'ACTIVE_QUALIFICATION_PROCESS' },
  @{ Message = 'Windows process inventory failed; resource recovery aborted'; Expected = 'PROCESS_INVENTORY_FAILED' },
  @{ Message = 'Docker resource inventory failed'; Expected = 'DOCKER_INVENTORY_FAILED' },
  @{ Message = 'Docker resource inspection failed'; Expected = 'DOCKER_INSPECTION_FAILED' },
  @{ Message = 'Docker resource metadata invalid'; Expected = 'DOCKER_METADATA_INVALID' },
  @{ Message = 'Orphaned qualification container cleanup failed'; Expected = 'CONTAINER_CLEANUP_FAILED' },
  @{ Message = 'Qualification temp path escaped the system temp directory'; Expected = 'TEMP_PATH_BOUNDARY_REJECTED' },
  @{ Message = 'unexpected value that may contain sensitive details'; Expected = 'RESOURCE_RECOVERY_FAILED' }
)
foreach ($diagnostic in $recoveryDiagnostics) {
  if ((Get-StripeHarnessRecoveryReasonCode -Message $diagnostic.Message) -cne $diagnostic.Expected) {
    throw "Recovery diagnostic classification mismatch: $($diagnostic.Expected)"
  }
}
$shortContainerId = '0123456789ab'
$fullContainerId = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
if (-not (Test-StripeHarnessContainerIdMatch -ListedId $shortContainerId -InspectedId $fullContainerId) -or
    (Test-StripeHarnessContainerIdMatch -ListedId $shortContainerId -InspectedId ('f' + $fullContainerId.Substring(1))) -or
    (Test-StripeHarnessContainerIdMatch -ListedId 'not-a-container' -InspectedId $fullContainerId)) {
  throw 'Docker short-ID recovery regression'
}
$recoverySource = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'stripe-harness-recovery.ps1') -Raw
if (-not $recoverySource.Contains('{{.Id}}|') -or
    -not $recoverySource.Contains('com.dorigjo.besa.owner-pid') -or
    -not $recoverySource.Contains('com.dorigjo.besa.run-id') -or
    $recoverySource -notmatch 'Test-StripeHarnessContainerIdMatch') { throw 'Docker canonical-ID inspection regression' }
$now = [DateTimeOffset]::UtcNow
$old = $now.AddMinutes(-30)
$validRunId = '00000000-0000-4000-8000-000000000001'
$tests = @(
  @{ Name = 'old fully bound container with dead owner is recoverable'; Expected = 1; Containers = @([pscustomobject]@{ Id='a'; Name='besa-stripe-qual-1234-0123456789'; Purpose='stripe-sandbox-qualification'; OwnerPid='1234'; RunId=$validRunId; Created=$old }); Processes=@() },
  @{ Name = 'active owner protects container'; Expected = 0; Containers = @([pscustomobject]@{ Id='a'; Name='besa-stripe-qual-1234-0123456789'; Purpose='stripe-sandbox-qualification'; OwnerPid='1234'; RunId=$validRunId; Created=$old }); Processes=@([pscustomobject]@{ ProcessId=1234; CommandLine='node stripe-sandbox-e2e.mjs' }) },
  @{ Name = 'reused process id conservatively protects an orphan'; Expected = 0; Containers = @([pscustomobject]@{ Id='a'; Name='besa-stripe-qual-1234-0123456789'; Purpose='stripe-sandbox-qualification'; OwnerPid='1234'; RunId=$validRunId; Created=$old }); Processes=@([pscustomobject]@{ ProcessId=1234; CommandLine='unrelated.exe' }) },
  @{ Name = 'owner process with unavailable command line is retained'; Expected = 0; Containers = @([pscustomobject]@{ Id='a'; Name='besa-stripe-qual-1234-0123456789'; Purpose='stripe-sandbox-qualification'; OwnerPid='1234'; RunId=$validRunId; Created=$old }); Processes=@([pscustomobject]@{ ProcessId=1234; CommandLine=$null }) },
  @{ Name = 'unrelated container is never selected'; Expected = 0; Containers = @([pscustomobject]@{ Id='a'; Name='postgres-other'; Purpose='stripe-sandbox-qualification'; OwnerPid='1234'; RunId=$validRunId; Created=$old }); Processes=@() },
  @{ Name = 'wrong purpose label is never selected'; Expected = 0; Containers = @([pscustomobject]@{ Id='a'; Name='besa-stripe-qual-1234-0123456789'; Purpose='other'; OwnerPid='1234'; RunId=$validRunId; Created=$old }); Processes=@() },
  @{ Name = 'recent orphan container is recoverable after complete process inventory'; Expected = 1; Containers = @([pscustomobject]@{ Id='a'; Name='besa-stripe-qual-1234-0123456789'; Purpose='stripe-sandbox-qualification'; OwnerPid='1234'; RunId=$validRunId; Created=$now.AddMinutes(-2) }); Processes=@() },
  @{ Name = 'owner label mismatch is never selected'; Expected = 0; Containers = @([pscustomobject]@{ Id='a'; Name='besa-stripe-qual-1234-0123456789'; Purpose='stripe-sandbox-qualification'; OwnerPid='9999'; RunId=$validRunId; Created=$old }); Processes=@() },
  @{ Name = 'missing run id is never selected'; Expected = 0; Containers = @([pscustomobject]@{ Id='a'; Name='besa-stripe-qual-1234-0123456789'; Purpose='stripe-sandbox-qualification'; OwnerPid='1234'; RunId=''; Created=$old }); Processes=@() },
  @{ Name = 'malformed run id is never selected'; Expected = 0; Containers = @([pscustomobject]@{ Id='a'; Name='besa-stripe-qual-1234-0123456789'; Purpose='stripe-sandbox-qualification'; OwnerPid='1234'; RunId='not-a-run-id'; Created=$old }); Processes=@() }
)
foreach ($testCase in $tests) {
  $plan = Get-StripeHarnessRecoveryPlan -Containers $testCase.Containers -Processes $testCase.Processes -ProcessInventoryComplete -Now $now
  if ($plan.Containers.Count -ne $testCase.Expected) { throw "Recovery regression failed: $($testCase.Name)" }
}
$directoryTests = @(
  @{ Name = 'old harness temp directory with dead owner is recoverable'; Expected = 1; NameValue = 'besa-stripe-qualification-1234-rand01'; LastWrite = $old; Processes = @() },
  @{ Name = 'active harness owner protects temp directory'; Expected = 0; NameValue = 'besa-stripe-qualification-1234-rand01'; LastWrite = $old; Processes = @([pscustomobject]@{ ProcessId=1234; CommandLine='node stripe-sandbox-e2e.mjs' }) },
  @{ Name = 'reused process id conservatively protects an orphan temp directory'; Expected = 0; NameValue = 'besa-stripe-qualification-1234-rand01'; LastWrite = $old; Processes = @([pscustomobject]@{ ProcessId=1234; CommandLine='unrelated.exe' }) },
  @{ Name = 'owner process with unavailable command line retains temp directory'; Expected = 0; NameValue = 'besa-stripe-qualification-1234-rand01'; LastWrite = $old; Processes = @([pscustomobject]@{ ProcessId=1234; CommandLine=$null }) },
  @{ Name = 'recent orphan temp directory is recoverable after complete process inventory'; Expected = 1; NameValue = 'besa-stripe-qualification-1234-rand01'; LastWrite = $now.AddMinutes(-2); Processes = @() },
  @{ Name = 'unrelated temp directory is never selected'; Expected = 0; NameValue = 'other-qualification-1234-random1'; LastWrite = $old; Processes = @() },
  @{ Name = 'empty temp directory run id is never selected'; Expected = 0; NameValue = 'besa-stripe-qualification-1234-'; LastWrite = $old; Processes = @() },
  @{ Name = 'overlong temp suffix is never selected'; Expected = 0; NameValue = 'besa-stripe-qualification-1234-random123'; LastWrite = $old; Processes = @() },
  @{ Name = 'punctuated temp suffix is never selected'; Expected = 0; NameValue = 'besa-stripe-qualification-1234-ab_cd1'; LastWrite = $old; Processes = @() }
)
foreach ($testCase in $directoryTests) {
  $directory = [pscustomobject]@{ Name=$testCase.NameValue; FullName=(Join-Path ([IO.Path]::GetTempPath()) $testCase.NameValue); LastWriteTimeUtc=$testCase.LastWrite.UtcDateTime }
  $plan = Get-StripeHarnessRecoveryPlan -Directories @($directory) -Processes $testCase.Processes -ProcessInventoryComplete -Now $now
  if ($plan.Directories.Count -ne $testCase.Expected) { throw "Directory recovery regression failed: $($testCase.Name)" }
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
Write-Output 'PASS: 19 recovery policy cases; eight redacted recovery diagnostic classifications; process-inventory fail-closed checks; Docker short-ID and owner/run-label binding; Windows Credential Manager synthetic write/read/delete round-trip passed.'
