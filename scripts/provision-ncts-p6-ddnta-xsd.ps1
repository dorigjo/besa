param(
  [Parameter(Mandatory = $true)]
  [string] $Destination,
  [string] $ArchivePath
)

$ErrorActionPreference = "Stop"
$archiveUri = "https://www.toll.no/files/13c969ca4f17af9236c62ab3fcc0c46d4400a2dc.7z"
$archiveSha256 = "ac0783d8bdec6fa7cd192e70bb75d8a5df7c93340ded02ebd3d4d4d283b46a2f"
$maximumArchiveBytes = 50MB
$maximumTotalSchemaBytes = 2MB
$schemaDirectory = "DDNTA_Appendices-6.4.1-v1.00/DDNTA_APP_X_6.4.1-v1.00(SfA)"
$expectedBundleSha256 = "d788c362e44f47cadbecbf843c70f39668211084763e05f78a6df2e233b9a2a3"
$members = [ordered]@{
  "CC013C.xsd" = "584268ae1daac84b238734950aba2cd3a6e44842163fc2c04d4fcb2b84b628ad"
  "CC014C.xsd" = "2ff51bb9eee552385f19c999d3dc3fd7351c9de98fbac6d5f3cdb445c27a3ade"
  "CC015C.xsd" = "33e06fb1c9865fbe2d7bcbb5012638fde8af93065c65ee4e7f97e7f35daeeb29"
  "ctypes.xsd" = "7ed40925984db34115be1686d3478fdff099219490da0869888cd5d503c4b7d9"
  "htypes.xsd" = "1b45c5548b45b6cfeb25d5218fb625620e0330e6be5d9887aae5465eb14b3b9d"
  "doc.xsd" = "b467c9d49026c116d62fda89c39a4706f36647e5d2da5cd1f26419ce7f107f12"
  "stypes.xsd" = "4d3ec20a6b0c1da478064dbfa3d7341d4b86436882588c2c87f010c4d52c0fc6"
  "tcl.xsd" = "e2e38ba5e8e87c69c0b96976818cf4125a3a2a0f97f60eeed37c161f43e51291"
}

function Read-BoundedBytes([System.IO.Stream] $Stream, [int] $Limit) {
  $buffer = [byte[]]::new(65536)
  $output = [System.IO.MemoryStream]::new()
  try {
    while (($count = $Stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
      if ($output.Length + $count -gt $Limit) { throw "Input exceeds its size limit." }
      $output.Write($buffer, 0, $count)
    }
    return ,$output.ToArray()
  } finally { $output.Dispose() }
}

function Invoke-BoundedTar([string[]] $Arguments, [int] $TimeoutSeconds = 30) {
  $start = [System.Diagnostics.ProcessStartInfo]::new()
  $start.FileName = "tar"
  $start.UseShellExecute = $false
  $start.CreateNoWindow = $true
  $start.RedirectStandardOutput = $true
  $start.RedirectStandardError = $true
  foreach ($argument in $Arguments) { [void]$start.ArgumentList.Add($argument) }
  $process = [System.Diagnostics.Process]::new()
  $process.StartInfo = $start
  if (-not $process.Start()) { throw "Could not start the platform tar utility." }
  $stdout = $process.StandardOutput.ReadToEndAsync()
  $stderr = $process.StandardError.ReadToEndAsync()
  if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
    $process.Kill($true)
    throw "The platform tar utility exceeded its time limit."
  }
  $output = $stdout.GetAwaiter().GetResult()
  $errorOutput = $stderr.GetAwaiter().GetResult()
  if ($process.ExitCode -ne 0) { throw "The platform tar operation failed: $($errorOutput.Substring(0, [Math]::Min(512, $errorOutput.Length)))" }
  return $output
}

if ($ArchivePath) {
  $sourcePath = [System.IO.Path]::GetFullPath($ArchivePath)
  if ((Get-Item -LiteralPath $sourcePath).Length -gt $maximumArchiveBytes) { throw "Archive exceeds its size limit." }
  $archiveBytes = [System.IO.File]::ReadAllBytes($sourcePath)
} else {
  $handler = [System.Net.Http.HttpClientHandler]::new()
  $handler.AllowAutoRedirect = $false
  $client = [System.Net.Http.HttpClient]::new($handler)
  $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
  $timeout = [System.Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(60))
  try {
    $response = $client.GetAsync($archiveUri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead,
      $timeout.Token).GetAwaiter().GetResult()
    try {
      if (-not $response.IsSuccessStatusCode) { throw "Official NCTS DDNTA request failed with HTTP $([int]$response.StatusCode)." }
      if ($response.Content.Headers.ContentLength -gt $maximumArchiveBytes) { throw "Archive exceeds its size limit." }
      $stream = $response.Content.ReadAsStream($timeout.Token)
      try { $archiveBytes = Read-BoundedBytes $stream $maximumArchiveBytes } finally { $stream.Dispose() }
    } finally { $response.Dispose() }
  } finally {
    $timeout.Dispose()
    $client.Dispose()
    $handler.Dispose()
  }
}

if ($archiveBytes.Length -eq 0 -or $archiveBytes.Length -gt $maximumArchiveBytes) { throw "Archive is empty or oversized." }
$actualArchiveHash = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($archiveBytes)).ToLowerInvariant()
if ($actualArchiveHash -cne $archiveSha256) { throw "Official NCTS DDNTA archive SHA-256 mismatch." }

$target = [System.IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $target -PathType Leaf) { throw "Destination is a file." }
if ((Test-Path -LiteralPath $target -PathType Container) -and @(Get-ChildItem -LiteralPath $target -Force).Count -gt 0) {
  throw "Destination must be new or empty; existing content is never overwritten."
}
$parent = Split-Path -Parent $target
New-Item -ItemType Directory -Path $parent -Force | Out-Null
$staging = Join-Path $parent (".ncts-provision-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $staging | Out-Null
$archiveTemp = Join-Path $staging "official.7z"
[System.IO.File]::WriteAllBytes($archiveTemp, $archiveBytes)
try {
  $listed = Invoke-BoundedTar @("-tf", $archiveTemp)
  $entries = @($listed -split "`r?`n" | Where-Object { $_.Length -gt 0 })
  if ($entries.Count -gt 1000 -or $entries | Where-Object { $_ -match '(^/|^[A-Za-z]:|(^|/)\.\.(?:/|$))' }) {
    throw "Official archive entry list is invalid or exceeds its bound."
  }
  $relative = @($members.Keys | ForEach-Object { "$schemaDirectory/$_" })
  foreach ($entry in $relative) {
    if (@($entries | Where-Object { $_ -ceq $entry }).Count -ne 1) { throw "Required NCTS schema is missing or ambiguous: $entry" }
  }
  [void](Invoke-BoundedTar (@("-xf", $archiveTemp, "-C", $staging, "--") + $relative))
  $extracted = Join-Path $staging $schemaDirectory.Replace('/', [System.IO.Path]::DirectorySeparatorChar)
  $content = @{}
  $totalBytes = 0
  foreach ($name in $members.Keys) {
    $file = Join-Path $extracted $name
    $bytes = [System.IO.File]::ReadAllBytes($file)
    $totalBytes += $bytes.Length
    $actual = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
    if ($totalBytes -gt $maximumTotalSchemaBytes -or $actual -cne $members[$name]) {
      throw "NCTS schema file size or SHA-256 mismatch: $name"
    }
    $content[$name] = $bytes
  }
  $bundleMaterial = ($members.Keys | ForEach-Object { "$_`0$($members[$_])" }) -join "`n"
  $bundleHash = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData(
    [Text.Encoding]::UTF8.GetBytes($bundleMaterial))).ToLowerInvariant()
  if ($bundleHash -cne $expectedBundleSha256) { throw "NCTS schema bundle digest mismatch." }

  New-Item -ItemType Directory -Path $target -Force | Out-Null
  foreach ($name in $members.Keys) {
    $path = Join-Path $target $name
    $handle = [System.IO.File]::Open($path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write,
      [System.IO.FileShare]::None)
    try { $handle.Write($content[$name], 0, $content[$name].Length) } finally { $handle.Dispose() }
  }
} finally {
  Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
}

[pscustomobject]@{
  schema = "Common Transit Convention NCTS-P6 DDNTA 6.4.1-v1.00, XSD 60.4.16, CC013C/CC014C/CC015C"
  jurisdiction = "Schema is shared DDNTA; local national adaptations are not included. Receiver profile remains explicitly IE-scoped."
  source = "https://www.toll.no/en/corporate/transport-and-customs-warehouse/ncts--the-norwegian-customs-electronic-transit-system/documentation-and-specifications-for-development-of-ncts-software"
  archiveSha256 = $actualArchiveHash
  schemaBundleSha256 = $bundleHash
  destination = $target
  note = "XSD 1.1 structures only; national adaptations, business rules, authority connection, declaration eligibility, acceptance, and legal compliance are not established. Archive is not redistributed by this repository."
} | ConvertTo-Json -Depth 4
