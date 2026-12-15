param([switch]$ManagedPayments, [switch]$SaveCredential, [switch]$PreflightOnly)

$ErrorActionPreference = 'Stop'
$secret = $null
$candidate = $null
$pointer = [IntPtr]::Zero
$secretInstalled = $false
$cliPathInstalled = $false
$previousStripeApiKey = $env:STRIPE_API_KEY
$previousStripeCliPath = $env:BESA_STRIPE_CLI_EXE
$previousNodeOptions = $env:NODE_OPTIONS
$mutex = $null
$mutexAcquired = $false
$historyStyle = $null
$exitCode = 1
$failureReasonCode = 'QUALIFICATION_FAILED'
$currentStep = $null
$credentialTarget = 'BESA/StripeSandboxQualification'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$postgresImage = 'postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73'

function Write-Step {
  param([string]$Step, [string]$Status, [string]$ReasonCode)
  if ($Status -eq 'START') { $script:currentStep = $Step }
  elseif ($script:currentStep -eq $Step) { $script:currentStep = $null }
  $record = [ordered]@{ step = $Step; status = $Status }
  if ($ReasonCode) { $record.reasonCode = $ReasonCode }
  Write-Output ($record | ConvertTo-Json -Compress)
}

function Invoke-CapturedNative {
  param([string]$Executable, [string[]]$Arguments, [string]$Step)
  $captured = @(& $Executable @Arguments 2>&1)
  $code = $LASTEXITCODE
  return [pscustomobject]@{ Output = $captured; ExitCode = $code; Step = $Step }
}

function Get-TestSummary {
  param([object[]]$Output)
  $joined = ($Output | ForEach-Object { [string]$_ }) -join "`n"
  $result = [ordered]@{ tests = $null; passed = $null; failed = $null; skipped = 0 }
  foreach ($name in @('tests', 'pass', 'fail', 'skipped')) {
    $match = [regex]::Match($joined, "(?m)^#\s+$name\s+(\d+)\s*$")
    if ($match.Success) {
      $key = switch ($name) { 'pass' { 'passed' } 'fail' { 'failed' } default { $name } }
      $result[$key] = [int]$match.Groups[1].Value
    }
  }
  return $result
}

function Get-JsonResultLine {
  param([object[]]$Output, [string]$Format)
  foreach ($line in @($Output | ForEach-Object { [string]$_ })) {
    if ($line -match '^\{') {
      try {
        $value = $line | ConvertFrom-Json
        if ($value.format -eq $Format) { return $value }
      } catch { }
    }
  }
  return $null
}

try {
  if ($PSVersionTable.PSVersion.Major -ne 5) {
    $failureReasonCode = 'WINDOWS_POWERSHELL_51_REQUIRED'
    throw 'Run this harness with Windows PowerShell 5.1'
  }
  $mutex = New-Object System.Threading.Mutex($false, 'Local\BesaStripeSandboxQualification')
  $mutexAcquired = $mutex.WaitOne(0)
  if (-not $mutexAcquired) {
    $failureReasonCode = 'QUALIFICATION_ALREADY_RUNNING'
    throw 'Another qualification run owns the local harness lock'
  }

  $failureReasonCode = 'REQUIRED_TOOL_MISSING'
  Write-Step 'tool-availability' 'START' $null
  $nodeCommand = Get-Command node.exe -ErrorAction SilentlyContinue
  $npmCommand = Get-Command npm.cmd -ErrorAction SilentlyContinue
  $dockerCommand = Get-Command docker.exe -ErrorAction SilentlyContinue
  if (-not $nodeCommand -or -not $npmCommand -or -not $dockerCommand) { throw 'Required executable unavailable' }
  $node = $nodeCommand.Source
  $npm = $npmCommand.Source
  $docker = $dockerCommand.Source
  Write-Step 'tool-availability' 'PASS' $null

  $failureReasonCode = 'STRIPE_CLI_NOT_FOUND'
  Write-Step 'stripe-cli-discovery' 'START' $null
  $npmRootResult = Invoke-CapturedNative $npm @('root', '--global') 'npm global root'
  if ($npmRootResult.ExitCode -ne 0 -or $npmRootResult.Output.Count -lt 1) { throw 'Global npm package root unavailable' }
  $npmRoot = ([string]$npmRootResult.Output[-1]).Trim()
  $stripePackage = Join-Path $npmRoot '@stripe\cli'
  $stripeCli = Join-Path $stripePackage 'node_modules\@stripe\cli-win32-x64\bin\stripe.exe'
  if (-not (Test-Path -LiteralPath $stripeCli -PathType Leaf)) {
    $stripeExe = Get-Command stripe.exe -ErrorAction SilentlyContinue
    if ($stripeExe) { $stripeCli = $stripeExe.Source } else { throw 'Stripe CLI executable unavailable' }
  }
  $cliVersionResult = Invoke-CapturedNative $stripeCli @('version') 'Stripe CLI version'
  if ($cliVersionResult.ExitCode -ne 0) { throw 'Stripe CLI version command failed' }
  Write-Step 'stripe-cli-discovery' 'PASS' $null

  $failureReasonCode = 'STRIPE_CLI_ACCOUNT_MISMATCH'
  Write-Step 'stripe-cli-version-and-account' 'START' $null
  Remove-Item Env:\STRIPE_API_KEY -ErrorAction SilentlyContinue
  $cliVersion = Invoke-CapturedNative $stripeCli @('version') 'Stripe CLI version'
  $cliIdentity = Invoke-CapturedNative $stripeCli @('whoami') 'Stripe CLI identity'
  if ($cliVersion.ExitCode -ne 0 -or $cliIdentity.ExitCode -ne 0) { throw 'Stripe CLI OAuth identity unavailable' }
  $identityText = ($cliIdentity.Output | ForEach-Object { [string]$_ }) -join "`n"
  $accountMatch = [regex]::Match($identityText, 'acct_[A-Za-z0-9]+')
  if (-not $accountMatch.Success -or $accountMatch.Value -cne 'acct_1Um9pxD4ithqihv2') { throw 'Stripe CLI is not authenticated to the pinned sandbox account' }
  $env:BESA_STRIPE_CLI_EXE = $stripeCli
  $cliPathInstalled = $true
  Write-Step 'stripe-cli-version-and-account' 'PASS' $null

  $failureReasonCode = 'DOCKER_ENGINE_UNAVAILABLE'
  Write-Step 'docker-engine' 'START' $null
  $dockerInfo = Invoke-CapturedNative $docker @('info', '--format', '{{.ServerVersion}}') 'Docker Engine info'
  if ($dockerInfo.ExitCode -ne 0 -or $dockerInfo.Output.Count -lt 1) { throw 'Docker Engine unavailable' }
  Write-Step 'docker-engine' 'PASS' $null

  $failureReasonCode = 'POSTGRES_IMAGE_UNAVAILABLE'
  Write-Step 'postgres-image' 'START' $null
  $imagePull = Invoke-CapturedNative $docker @('pull', '--quiet', $postgresImage) 'Pinned PostgreSQL image pull'
  if ($imagePull.ExitCode -ne 0) { throw 'Pinned PostgreSQL image pull failed' }
  $imageInspect = Invoke-CapturedNative $docker @('image', 'inspect', $postgresImage, '--format', '{{index .RepoDigests 0}}') 'Pinned PostgreSQL image verification'
  if ($imageInspect.ExitCode -ne 0 -or [string]$imageInspect.Output[-1] -cne $postgresImage) { throw 'Pinned PostgreSQL image digest mismatch' }
  Write-Step 'postgres-image' 'PASS' $null

  Push-Location $root
  try {
    $failureReasonCode = 'SDK_BUILD_FAILED'
    Write-Step 'sdk-build' 'START' $null
    $sdkBuild = Invoke-CapturedNative $npm @('run', 'build') 'SDK build'
    if ($sdkBuild.ExitCode -ne 0) { throw 'SDK build failed before qualification' }
    Write-Step 'sdk-build' 'PASS' $null

    $failureReasonCode = 'HARNESS_SYNTAX_CHECK_FAILED'
    Write-Step 'harness-node-syntax' 'START' $null
    $syntax = Invoke-CapturedNative $node @('--check', 'examples/commercial-verifier/scripts/stripe-sandbox-e2e.mjs') 'Node syntax check'
    if ($syntax.ExitCode -ne 0) { throw 'Node syntax check failed' }
    Write-Step 'harness-node-syntax' 'PASS' $null

    $failureReasonCode = 'HARNESS_REGRESSION_TESTS_FAILED'
    Write-Step 'harness-regression-tests' 'START' $null
    $harnessTests = Invoke-CapturedNative $node @('--test', '--test-reporter=tap',
      'scripts/stripe-sandbox-qualification.test.mjs', 'examples/commercial-verifier/test/stripe-sandbox-e2e.test.mjs') 'Harness regression tests'
    $harnessSummary = Get-TestSummary $harnessTests.Output
    if ($harnessTests.ExitCode -ne 0 -or $harnessSummary.failed -ne 0 -or $harnessSummary.tests -eq $null) { throw 'Harness regression tests failed' }
    Write-Step 'harness-regression-tests' 'PASS' $null

    $failureReasonCode = 'HARNESS_RECOVERY_TESTS_FAILED'
    Write-Step 'harness-recovery-tests' 'START' $null
    $recoveryTests = Invoke-CapturedNative (Join-Path $PSHOME 'powershell.exe') @('-NoProfile', '-File',
      (Join-Path $root 'scripts\stripe-harness-recovery.test.ps1')) 'Windows PowerShell recovery tests'
    if ($recoveryTests.ExitCode -ne 0 -or (($recoveryTests.Output | ForEach-Object { [string]$_ }) -join "`n") -notmatch 'PASS: 19 recovery policy cases; eight redacted recovery diagnostic classifications; process-inventory fail-closed checks; Docker short-ID and owner/run-label binding; Windows Credential Manager synthetic write/read/delete round-trip passed') {
      throw 'Windows PowerShell resource recovery tests failed'
    }
    Write-Step 'harness-recovery-tests' 'PASS' $null

    $failureReasonCode = 'COMMERCIAL_VERIFIER_TESTS_FAILED'
    Write-Step 'commercial-verifier-tests' 'START' $null
    $verifierRoot = Join-Path $root 'examples\commercial-verifier'
    $testFiles = @(Get-ChildItem -LiteralPath (Join-Path $verifierRoot 'test') -Filter '*.test.mjs' -File |
      Sort-Object Name | ForEach-Object { $_.FullName })
    if ($testFiles.Count -eq 0) { throw 'Commercial Verifier test files unavailable' }
    Push-Location $verifierRoot
    try {
      $commercialArgs = @('--test', '--test-reporter=tap') + $testFiles
      $commercialResult = Invoke-CapturedNative $node $commercialArgs 'Commercial Verifier tests'
    } finally { Pop-Location }
    $commercialSummary = Get-TestSummary $commercialResult.Output
    if ($commercialResult.ExitCode -ne 0 -or $commercialSummary.failed -ne 0 -or $commercialSummary.tests -eq $null) { throw 'Commercial Verifier tests failed' }
    Write-Step 'commercial-verifier-tests' 'PASS' $null
    ([ordered]@{ step = 'commercial-verifier-tests'; status = if ($commercialSummary.skipped -gt 0) { 'PASS_WITH_SKIPS' } else { 'PASS' }; summary = $commercialSummary }) |
      ConvertTo-Json -Compress | Write-Output

    $failureReasonCode = 'COMMERCIAL_POSTGRES_E2E_FAILED'
    Write-Step 'commercial-postgres-e2e' 'START' $null
    Push-Location $verifierRoot
    try { $postgresResult = Invoke-CapturedNative $node @('test/postgres-e2e.mjs') 'Commercial PostgreSQL E2E' }
    finally { Pop-Location }
    $postgresCleanup = Get-JsonResultLine $postgresResult.Output 'besa-commercial-postgres-e2e-cleanup-v1'
    if ($postgresResult.ExitCode -ne 0 -or -not $postgresCleanup -or
        $postgresCleanup.status -ne 'PASS' -or $postgresCleanup.postgresClientClosed -ne $true -or
        $postgresCleanup.postgresContainerRemoved -ne $true) {
      $diagnosticFound = $false
      foreach ($line in @($postgresResult.Output | ForEach-Object { [string]$_ })) {
        if ($line -match '^\{"format":"besa-commercial-postgres-e2e-v1"') {
          Write-Output $line
          $diagnosticFound = $true
        }
      }
      if (-not $diagnosticFound) {
        Write-Output '{"format":"besa-commercial-postgres-e2e-v1","status":"FAIL","phase":"wrapper","reasonCode":"POSTGRES_FAILURE_DIAGNOSTIC_MISSING"}'
      }
      throw 'Commercial PostgreSQL E2E failed; inspect redacted phase diagnostics above'
    }
    Write-Step 'commercial-postgres-e2e' 'PASS' $null

    $failureReasonCode = 'STRIPE_CLI_WEBHOOK_PREFLIGHT_FAILED'
    Write-Step 'stripe-cli-webhook-preflight' 'START' $null
    $listenerPreflight = Invoke-CapturedNative $node @('examples/commercial-verifier/scripts/stripe-sandbox-e2e.mjs', '--preflight') 'Stripe CLI webhook preflight'
    $preflightResult = Get-JsonResultLine $listenerPreflight.Output 'besa-stripe-sandbox-preflight-v1'
    if ($listenerPreflight.ExitCode -ne 0 -or -not $preflightResult -or $preflightResult.status -ne 'PASS' -or
        $preflightResult.cliListenerReady -ne $true -or $preflightResult.cleanupConfirmed -ne $true) {
      foreach ($line in @($listenerPreflight.Output | ForEach-Object { [string]$_ })) {
        if ($line -match '^\{"format":"besa-stripe-sandbox-progress-v1"') { Write-Output $line }
      }
      if ($preflightResult -and $preflightResult.reasonCode) { $failureReasonCode = [string]$preflightResult.reasonCode }
      throw 'Stripe CLI webhook preflight failed'
    }
    Write-Step 'stripe-cli-webhook-preflight' 'PASS' $null

  $failureReasonCode = 'STRIPE_NETWORK_PREFLIGHT_FAILED'
  Write-Step 'stripe-network-preflight' 'START' $null
  $networkResult = Invoke-CapturedNative $node @('--use-system-ca', 'examples/commercial-verifier/scripts/stripe-sandbox-e2e.mjs', '--network-preflight') 'Stripe DNS and TLS preflight'
  $networkSummary = Get-JsonResultLine $networkResult.Output 'besa-stripe-network-preflight-v1'
  if ($networkResult.ExitCode -ne 0 -or -not $networkSummary -or $networkSummary.status -ne 'PASS' -or
      $networkSummary.certificateVerification -ne 'ENABLED' -or $networkSummary.httpRequestSent -ne $false) {
    foreach ($line in @($networkResult.Output | ForEach-Object { [string]$_ })) {
      if ($line -match '^\{"format":"besa-stripe-sandbox-progress-v1"' -or
          $line -match '^\{"format":"besa-stripe-network-preflight-v1"') { Write-Output $line }
    }
    if ($networkSummary -and $networkSummary.reasonCode) { $failureReasonCode = [string]$networkSummary.reasonCode }
    throw 'Stripe network preflight failed with TLS verification enabled'
  }
  foreach ($line in @($networkResult.Output | ForEach-Object { [string]$_ })) {
    if ($line -match '^\{"format":"besa-stripe-sandbox-progress-v1"' -or
        $line -match '^\{"format":"besa-stripe-network-preflight-v1"') { Write-Output $line }
  }
  Write-Step 'stripe-network-preflight' 'PASS' $null

    $failureReasonCode = 'STALE_HARNESS_RESOURCE_RECOVERY_FAILED'
    Write-Step 'prior-run-cleanup-check' 'START' $null
    . (Join-Path $root 'scripts\stripe-harness-recovery.ps1')
    try { $recovery = Invoke-StripeHarnessResourceRecovery -DockerPath $docker }
    catch {
      $failureReasonCode = Get-StripeHarnessRecoveryReasonCode -Message $_.Exception.Message
      ([ordered]@{ step = 'prior-run-cleanup-diagnostic'; status = 'FAIL'; reasonCode = $failureReasonCode }) |
        ConvertTo-Json -Compress | Write-Output
      throw 'Prior-run resource recovery failed; inspect the redacted reason code'
    }
    ([ordered]@{ step = 'prior-run-cleanup'; status = 'PASS'; removedContainers = $recovery.RemovedContainers;
      removedDirectories = $recovery.RemovedDirectories }) | ConvertTo-Json -Compress | Write-Output
    Write-Step 'prior-run-cleanup-check' 'PASS' $null
  } finally { Pop-Location }

  if ($PreflightOnly) {
    Write-Step 'qualification-preflight' 'PASS' $null
    $exitCode = 0
  } else {
  if ($env:STRIPE_SECRET_KEY) {
    $failureReasonCode = 'EXISTING_STRIPE_KEY_REFUSED'
    throw 'Refusing to overwrite an existing Stripe key environment variable'
  }

  try {
    $historyStyle = [string](Get-PSReadLineOption).HistorySaveStyle
    Set-PSReadLineOption -HistorySaveStyle SaveNothing
  } catch { $historyStyle = $null }

  . (Join-Path $root 'scripts\stripe-credential-manager.ps1')
  $failureReasonCode = 'CREDENTIAL_MANAGER_READ_FAILED'
  Write-Step 'hidden-test-key-input' 'START' $null
  try { $candidate = [BesaStripeCredentialManager]::Read($credentialTarget) }
  catch {
    $readException = $_.Exception
    ([ordered]@{ step = 'credential-manager-read-diagnostic'; status = 'FAIL'; targetConfigured =
      -not [string]::IsNullOrWhiteSpace($credentialTarget); errorType = $readException.GetType().FullName;
      errorHResult = $readException.HResult }) | ConvertTo-Json -Compress | Write-Output
    throw 'Windows Credential Manager access failed'
  }
  if ($candidate -and $candidate -cnotmatch '^(?:sk|rk)_test_[A-Za-z0-9_]{8,}$') {
    $candidate = $null
    $failureReasonCode = 'STORED_CREDENTIAL_REJECTED'
    throw 'Stored credential is not an accepted Stripe sandbox key'
  }
  if (-not $candidate) {
    $failureReasonCode = 'KEY_PREFIX_REJECTED'
    try { $secret = Read-Host 'Enter Stripe TEST secret key (hidden; sk_test_ or rk_test_)' -AsSecureString }
    catch {
      $failureReasonCode = 'KEY_INPUT_UNAVAILABLE'
      throw 'Interactive hidden key input is unavailable'
    }
  $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
  $candidate = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
  if ($candidate -cnotmatch '^(?:sk|rk)_test_[A-Za-z0-9_]{8,}$') { throw 'Only Stripe sandbox keys are accepted' }
  if ($SaveCredential) {
    $failureReasonCode = 'CREDENTIAL_MANAGER_WRITE_FAILED'
    try { [BesaStripeCredentialManager]::Write($credentialTarget, $candidate) }
    catch { throw 'Could not save sandbox credential in Windows Credential Manager' }
  }
  }
  $env:STRIPE_SECRET_KEY = $candidate
  $secretInstalled = $true
  $candidate = $null
  if ($pointer -ne [IntPtr]::Zero) {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
    $pointer = [IntPtr]::Zero
  }
  if ($secret) { $secret.Dispose(); $secret = $null }
  Write-Step 'hidden-test-key-input' 'PASS' $null

  $failureReasonCode = 'STRIPE_SANDBOX_E2E_FAILED'
  Write-Step 'stripe-sandbox-e2e' 'START' $null
  if ($null -eq $previousNodeOptions -or $previousNodeOptions -notmatch '(^|\s)--use-system-ca(\s|$)') {
    $env:NODE_OPTIONS = (($previousNodeOptions + ' --use-system-ca').Trim())
  }
  Push-Location $root
  try {
    $qualificationArgs = @('examples/commercial-verifier/scripts/stripe-sandbox-e2e.mjs')
    if ($ManagedPayments) { $qualificationArgs += '--managed-payments' }
    $e2eResult = Invoke-CapturedNative $node $qualificationArgs 'Stripe sandbox E2E'
  } finally {
    Pop-Location
    if ($null -ne $previousNodeOptions) { $env:NODE_OPTIONS = $previousNodeOptions }
    else { Remove-Item Env:\NODE_OPTIONS -ErrorAction SilentlyContinue }
  }
  foreach ($line in @($e2eResult.Output | ForEach-Object { [string]$_ })) {
    if ($line -match '^\{"format":"besa-stripe-sandbox-progress-v1"' -or
        $line -match '^\{"format":"besa-stripe-sandbox-qualification-v1"') { Write-Output $line }
  }
  $qualificationResult = Get-JsonResultLine $e2eResult.Output 'besa-stripe-sandbox-qualification-v1'
  if ($e2eResult.ExitCode -ne 0 -or -not $qualificationResult -or $qualificationResult.status -ne 'PASS') {
    if ($qualificationResult -and $qualificationResult.reasonCode -match '^[A-Z0-9_]{1,64}$') {
      $failureReasonCode = [string]$qualificationResult.reasonCode
    }
    throw 'Stripe sandbox E2E failed; inspect redacted step diagnostics above'
  }
  Write-Step 'stripe-sandbox-e2e' 'PASS' $null
  $failureReasonCode = $null
  $exitCode = 0
  }
} catch {
  if ($currentStep) { Write-Step $currentStep 'FAIL' $failureReasonCode }
  Write-Step 'qualification' 'FAIL' $failureReasonCode
  $exitCode = 1
} finally {
  if ($pointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
  if ($secret) { $secret.Dispose() }
  $candidate = $null
  if ($secretInstalled) { Remove-Item Env:\STRIPE_SECRET_KEY -ErrorAction SilentlyContinue }
  if ($null -ne $previousStripeCliPath) { $env:BESA_STRIPE_CLI_EXE = $previousStripeCliPath }
  elseif ($cliPathInstalled) { Remove-Item Env:\BESA_STRIPE_CLI_EXE -ErrorAction SilentlyContinue }
  if ($null -ne $previousStripeApiKey) { $env:STRIPE_API_KEY = $previousStripeApiKey }
  else { Remove-Item Env:\STRIPE_API_KEY -ErrorAction SilentlyContinue }
  if ($null -ne $previousNodeOptions) { $env:NODE_OPTIONS = $previousNodeOptions }
  else { Remove-Item Env:\NODE_OPTIONS -ErrorAction SilentlyContinue }
  if ($historyStyle) { try { Set-PSReadLineOption -HistorySaveStyle $historyStyle } catch { } }
  if ($mutexAcquired -and $mutex) { try { $mutex.ReleaseMutex() } catch { }; $mutex.Dispose() }
}

exit $exitCode
