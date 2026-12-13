function Get-StripeHarnessRecoveryPlan {
  param(
    [object[]]$Containers = @(),
    [object[]]$Directories = @(),
    [object[]]$Processes = @(),
    [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow,
    [int]$MinimumAgeMinutes = 15
  )

  $processIds = @{}
  foreach ($process in $Processes) {
    if ($process.CommandLine -match 'stripe-sandbox-e2e\.mjs') { $processIds[[string]$process.ProcessId] = $true }
  }
  $containerCleanup = @()
  foreach ($container in $Containers) {
    $match = [regex]::Match([string]$container.Name, '^besa-stripe-qual-(\d+)-[a-f0-9]{10}$')
    if (-not $match.Success -or $container.Purpose -cne 'stripe-sandbox-qualification') { continue }
    $age = ($Now - [DateTimeOffset]$container.Created).TotalMinutes
    $ownerId = $match.Groups[1].Value
    if ($age -ge $MinimumAgeMinutes -and -not $processIds.ContainsKey($ownerId)) {
      $containerCleanup += $container
    }
  }

  $directoryCleanup = @()
  foreach ($directory in $Directories) {
    $match = [regex]::Match([string]$directory.Name, '^besa-stripe-qualification-(\d+)-[A-Za-z0-9_-]+$')
    if (-not $match.Success) { continue }
    $age = ($Now.UtcDateTime - ([DateTime]$directory.LastWriteTimeUtc).ToUniversalTime()).TotalMinutes
    $ownerId = $match.Groups[1].Value
    if ($age -ge $MinimumAgeMinutes -and -not $processIds.ContainsKey($ownerId)) {
      $directoryCleanup += $directory
    }
  }

  [pscustomobject]@{ Containers = @($containerCleanup); Directories = @($directoryCleanup) }
}

function Invoke-StripeHarnessResourceRecovery {
  param([string]$DockerPath)

  $containerIds = @(& $DockerPath @('ps', '--all', '--quiet', '--filter', 'label=com.dorigjo.besa.purpose=stripe-sandbox-qualification') 2>&1)
  if ($LASTEXITCODE -ne 0) { throw 'Docker resource inventory failed' }
  $containers = @()
  foreach ($idValue in $containerIds) {
    $id = ([string]$idValue).Trim()
    if ($id -notmatch '^[a-f0-9]{64}$') { continue }
    $details = @(& $DockerPath @('inspect', $id, '--format', '{{.Name}}|{{.Created}}|{{index .Config.Labels "com.dorigjo.besa.purpose"}}') 2>&1)
    if ($LASTEXITCODE -ne 0 -or $details.Count -ne 1) { throw 'Docker resource inspection failed' }
    $parts = ([string]$details[0]) -split '\|', 3
    if ($parts.Count -ne 3) { throw 'Docker resource metadata invalid' }
    $name = $parts[0].TrimStart('/')
    $ownerMatch = [regex]::Match($name, '^besa-stripe-qual-(\d+)-[a-f0-9]{10}$')
    if (-not $ownerMatch.Success) { continue }
    $ownerProcess = Get-CimInstance Win32_Process -Filter "ProcessId = $($ownerMatch.Groups[1].Value)" -ErrorAction SilentlyContinue
    $containers += [pscustomobject]@{ Id = $id; Name = $name; Created = [DateTimeOffset]::Parse($parts[1]);
      Purpose = $parts[2]; OwnerProcessPresent = ($ownerProcess -and $ownerProcess.CommandLine -match 'stripe-sandbox-e2e\.mjs') }
  }

  $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
  $directories = @(Get-ChildItem -LiteralPath $tempRoot -Directory -Filter 'besa-stripe-qualification-*' -ErrorAction SilentlyContinue |
    Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
    ForEach-Object {
      $match = [regex]::Match($_.Name, '^besa-stripe-qualification-(\d+)-[A-Za-z0-9_-]+$')
      $ownerProcess = if ($match.Success) { Get-CimInstance Win32_Process -Filter "ProcessId = $($match.Groups[1].Value)" -ErrorAction SilentlyContinue }
      [pscustomobject]@{ Name = $_.Name; FullName = $_.FullName; LastWriteTimeUtc = $_.LastWriteTimeUtc;
        OwnerProcessPresent = ($ownerProcess -and $ownerProcess.CommandLine -match 'stripe-sandbox-e2e\.mjs') }
    })

  $active = @(Get-CimInstance Win32_Process -Filter "name = 'node.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match 'stripe-sandbox-e2e\.mjs' })
  if ($active.Count -gt 0) { throw 'An active Stripe qualification process was detected; recovery will not touch its resources' }

  $plan = Get-StripeHarnessRecoveryPlan -Containers $containers -Directories $directories -Processes $active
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
