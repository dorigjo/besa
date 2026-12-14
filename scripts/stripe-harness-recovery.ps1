function Get-StripeHarnessRecoveryPlan {
  param(
    [object[]]$Containers = @(),
    [object[]]$Directories = @(),
    [object[]]$Processes = @(),
    [switch]$ProcessInventoryComplete,
    [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow,
    [int]$MinimumAgeMinutes = 0
  )

  if (-not $ProcessInventoryComplete) { throw 'Process inventory was not verified; resource recovery aborted' }

  $processIds = @{}
  foreach ($process in $Processes) {
    if ([string]$process.ProcessId -match '^\d+$') { $processIds[[string]$process.ProcessId] = $true }
  }
  $containerCleanup = @()
  foreach ($container in $Containers) {
    $match = [regex]::Match([string]$container.Name, '^besa-stripe-qual-(\d+)-[a-f0-9]{10}$')
    if (-not $match.Success -or $container.Purpose -cne 'stripe-sandbox-qualification') { continue }
    $ownerId = $match.Groups[1].Value
    if ([string]$container.OwnerPid -cne $ownerId -or
        [string]$container.RunId -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { continue }
    $age = ($Now - [DateTimeOffset]$container.Created).TotalMinutes
    if ($age -ge $MinimumAgeMinutes -and -not $processIds.ContainsKey($ownerId)) {
      $containerCleanup += $container
    }
  }

  $directoryCleanup = @()
  foreach ($directory in $Directories) {
    $match = [regex]::Match([string]$directory.Name, '^besa-stripe-qualification-(\d+)-[A-Za-z0-9]{6}$')
    if (-not $match.Success) { continue }
    $age = ($Now.UtcDateTime - ([DateTime]$directory.LastWriteTimeUtc).ToUniversalTime()).TotalMinutes
    $ownerId = $match.Groups[1].Value
    if ($age -ge $MinimumAgeMinutes -and -not $processIds.ContainsKey($ownerId)) {
      $directoryCleanup += $directory
    }
  }

  [pscustomobject]@{ Containers = @($containerCleanup); Directories = @($directoryCleanup) }
}

function Get-StripeHarnessProcessSnapshot {
  param([scriptblock]$Query = { Get-CimInstance Win32_Process -ErrorAction Stop })
  try { return @(& $Query) }
  catch { throw 'Windows process inventory failed; resource recovery aborted' }
}

function Get-StripeHarnessRecoveryReasonCode {
  param([string]$Message)
  switch -CaseSensitive ($Message) {
    'An active Stripe qualification process was detected; recovery will not touch its resources' { return 'ACTIVE_QUALIFICATION_PROCESS' }
    'Windows process inventory failed; resource recovery aborted' { return 'PROCESS_INVENTORY_FAILED' }
    'Docker resource inventory failed' { return 'DOCKER_INVENTORY_FAILED' }
    'Docker resource inspection failed' { return 'DOCKER_INSPECTION_FAILED' }
    'Docker resource metadata invalid' { return 'DOCKER_METADATA_INVALID' }
    'Orphaned qualification container cleanup failed' { return 'CONTAINER_CLEANUP_FAILED' }
    'Qualification temp path escaped the system temp directory' { return 'TEMP_PATH_BOUNDARY_REJECTED' }
    default { return 'RESOURCE_RECOVERY_FAILED' }
  }
}

function Test-StripeHarnessContainerIdMatch {
  param([string]$ListedId, [string]$InspectedId)
  return $ListedId -match '^[a-f0-9]{12,64}$' -and
    $InspectedId -match '^[a-f0-9]{64}$' -and
    $InspectedId.StartsWith($ListedId, [StringComparison]::OrdinalIgnoreCase)
}

function Invoke-StripeHarnessResourceRecovery {
  param([string]$DockerPath)

  $processes = Get-StripeHarnessProcessSnapshot
  $active = @($processes | Where-Object { $_.CommandLine -match 'stripe-sandbox-e2e\.mjs' })
  if ($active.Count -gt 0) { throw 'An active Stripe qualification process was detected; recovery will not touch its resources' }

  $containerIds = @(& $DockerPath @('ps', '--all', '--quiet', '--filter', 'label=com.dorigjo.besa.purpose=stripe-sandbox-qualification') 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'Docker resource inventory failed' }
  $containers = @()
  foreach ($idValue in $containerIds) {
    $id = ([string]$idValue).Trim()
    if ($id -notmatch '^[a-f0-9]{12,64}$') { continue }
    $details = @(& $DockerPath @('inspect', $id, '--format', '{{.Id}}|{{.Name}}|{{.Created}}|{{index .Config.Labels "com.dorigjo.besa.purpose"}}|{{index .Config.Labels "com.dorigjo.besa.owner-pid"}}|{{index .Config.Labels "com.dorigjo.besa.run-id"}}') 2>&1)
    if ($LASTEXITCODE -ne 0 -or $details.Count -ne 1) { throw 'Docker resource inspection failed' }
    $parts = ([string]$details[0]) -split '\|', 6
    if ($parts.Count -ne 6 -or -not (Test-StripeHarnessContainerIdMatch -ListedId $id -InspectedId $parts[0])) {
      throw 'Docker resource metadata invalid'
    }
    $fullId = $parts[0]
    $name = $parts[1].TrimStart('/')
    $ownerMatch = [regex]::Match($name, '^besa-stripe-qual-(\d+)-[a-f0-9]{10}$')
    if (-not $ownerMatch.Success) { continue }
    $ownerProcess = $processes | Where-Object { [string]$_.ProcessId -ceq $ownerMatch.Groups[1].Value } | Select-Object -First 1
    $containers += [pscustomobject]@{ Id = $fullId; Name = $name; Created = [DateTimeOffset]::Parse($parts[2]);
      Purpose = $parts[3]; OwnerPid = $parts[4]; RunId = $parts[5];
      OwnerProcessPresent = ($null -ne $ownerProcess) }
  }

  $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
  $directories = @(Get-ChildItem -LiteralPath $tempRoot -Directory -Filter 'besa-stripe-qualification-*' -ErrorAction Stop |
    Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
    ForEach-Object {
      $match = [regex]::Match($_.Name, '^besa-stripe-qualification-(\d+)-[A-Za-z0-9_-]+$')
      $ownerProcess = if ($match.Success) { $processes | Where-Object { [string]$_.ProcessId -ceq $match.Groups[1].Value } | Select-Object -First 1 }
      [pscustomobject]@{ Name = $_.Name; FullName = $_.FullName; LastWriteTimeUtc = $_.LastWriteTimeUtc;
        OwnerProcessPresent = ($null -ne $ownerProcess) }
    })

  $plan = Get-StripeHarnessRecoveryPlan -Containers $containers -Directories $directories -Processes $processes -ProcessInventoryComplete
  foreach ($container in $plan.Containers) {
    if ($container.OwnerProcessPresent) { continue }
    $removed = @(& $DockerPath @('rm', '--force', '--volumes', $container.Id) 2>&1)
    if ($LASTEXITCODE -ne 0) { throw 'Orphaned qualification container cleanup failed' }
  }
  foreach ($directory in $plan.Directories) {
    if ($directory.OwnerProcessPresent) { continue }
    $fullPath = [IO.Path]::GetFullPath($directory.FullName)
    if (-not $fullPath.StartsWith($tempRoot.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar,
        [StringComparison]::OrdinalIgnoreCase)) { throw 'Qualification temp path escaped the system temp directory' }
    Remove-Item -LiteralPath $fullPath -Recurse -Force -ErrorAction Stop
  }
  [pscustomobject]@{ RemovedContainers = $plan.Containers.Count; RemovedDirectories = $plan.Directories.Count }
}
