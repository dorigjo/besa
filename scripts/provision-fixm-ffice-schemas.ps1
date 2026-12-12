param(
  [Parameter(Mandatory = $true)]
  [string] $Destination,
  [string] $ArchivePath
)

$ErrorActionPreference = "Stop"
$archiveUri = "https://www.fixm.aero/releases/FFICE-Msg-1.1.0/FIXM_Ffice_Message_v1.1.0_with_Core_v4.3.0_Schemas.zip"
$archiveSha256 = "c1f77b02f97272cf09d191781ee4ad933a3dfa03499089cc2455676dba5e6bf9"
$treeSha256 = "cf2023e52f872fb56bab71fd2fa631f9bf5b06a0b81b1d0cd93cded318557e21"
$maximumArchiveBytes = 20MB
$maximumSchemaBytes = 4MB
$maximumSchemaFiles = 200

function Read-BoundedBytes([System.IO.Stream] $Stream, [int] $Limit) {
  $buffer = [byte[]]::new(8192)
  $output = [System.IO.MemoryStream]::new()
  try {
    while (($count = $Stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
      if ($output.Length + $count -gt $Limit) { throw "Input exceeds its size limit." }
      $output.Write($buffer, 0, $count)
    }
    return ,$output.ToArray()
  } finally { $output.Dispose() }
}

if ($ArchivePath) {
  $sourcePath = [System.IO.Path]::GetFullPath($ArchivePath)
  if ((Get-Item -LiteralPath $sourcePath).Length -gt $maximumArchiveBytes) { throw "FIXM archive exceeds its size limit." }
  $archiveBytes = [System.IO.File]::ReadAllBytes($sourcePath)
} else {
  $handler = [System.Net.Http.HttpClientHandler]::new()
  $handler.AllowAutoRedirect = $false
  $client = [System.Net.Http.HttpClient]::new($handler)
  $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
  $timeout = [System.Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(30))
  try {
    $response = $client.GetAsync($archiveUri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead,
      $timeout.Token).GetAwaiter().GetResult()
    try {
      if (-not $response.IsSuccessStatusCode) { throw "Official FIXM archive request failed with HTTP $([int]$response.StatusCode)." }
      if ($response.Content.Headers.ContentLength -gt $maximumArchiveBytes) { throw "FIXM archive exceeds its size limit." }
      $stream = $response.Content.ReadAsStream($timeout.Token)
      try { $archiveBytes = Read-BoundedBytes $stream $maximumArchiveBytes } finally { $stream.Dispose() }
    } finally { $response.Dispose() }
  } finally {
    $timeout.Dispose()
    $client.Dispose()
    $handler.Dispose()
  }
}

if ($archiveBytes.Length -eq 0 -or $archiveBytes.Length -gt $maximumArchiveBytes) { throw "FIXM archive is empty or oversized." }
$archiveHash = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($archiveBytes)).ToLowerInvariant()
if ($archiveHash -cne $archiveSha256) { throw "Official FIXM archive SHA-256 mismatch." }

$target = [System.IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $target -PathType Leaf) { throw "Destination is a file." }
if ((Test-Path -LiteralPath $target -PathType Container) -and @(Get-ChildItem -LiteralPath $target -Force).Count -gt 0) {
  throw "Destination must be new or empty; existing content is never overwritten."
}
New-Item -ItemType Directory -Path $target -Force | Out-Null
$archiveStream = [System.IO.MemoryStream]::new($archiveBytes, $false)
$zip = [System.IO.Compression.ZipArchive]::new($archiveStream, [System.IO.Compression.ZipArchiveMode]::Read, $false)
$schemaCount = 0
$totalExpandedBytes = 0L
try {
  foreach ($entry in $zip.Entries) {
    $name = $entry.FullName.Replace('\', '/')
    if ($name.StartsWith('/') -or $name -match '(^|/)\.\.?(/|$)' -or $name -match '^[A-Za-z]:') {
      throw "Unsafe path in hash-pinned FIXM archive."
    }
    if ($entry.Name -eq '' -or -not $name.StartsWith('schemas/', [StringComparison]::Ordinal)) { continue }
    if (-not $name.EndsWith('.xsd', [StringComparison]::OrdinalIgnoreCase)) { continue }
    if (++$schemaCount -gt $maximumSchemaFiles -or $entry.Length -gt $maximumSchemaBytes) {
      throw "FIXM schema count or file size exceeds its bound."
    }
    $totalExpandedBytes += $entry.Length
    if ($totalExpandedBytes -gt 20MB) { throw "Expanded FIXM schema tree exceeds its size bound." }
    $relative = $name.Substring('schemas/'.Length)
    $destinationPath = [System.IO.Path]::GetFullPath((Join-Path (Join-Path $target 'schemas') $relative))
    $allowedRoot = [System.IO.Path]::GetFullPath((Join-Path $target 'schemas')) + [System.IO.Path]::DirectorySeparatorChar
    if (-not $destinationPath.StartsWith($allowedRoot, [StringComparison]::OrdinalIgnoreCase)) {
      throw "FIXM schema archive path escaped the destination."
    }
    New-Item -ItemType Directory -Path (Split-Path -Parent $destinationPath) -Force | Out-Null
    $input = $entry.Open()
    try { $bytes = Read-BoundedBytes $input $maximumSchemaBytes } finally { $input.Dispose() }
    $file = [System.IO.File]::Open($destinationPath, [System.IO.FileMode]::CreateNew,
      [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try { $file.Write($bytes, 0, $bytes.Length) } finally { $file.Dispose() }
  }
} finally {
  $zip.Dispose()
  $archiveStream.Dispose()
}

if ($schemaCount -ne 170) { throw "Expected 170 pinned FIXM XSD files; extracted $schemaCount." }
$rows = Get-ChildItem (Join-Path $target 'schemas') -Recurse -File -Filter *.xsd | ForEach-Object {
  $relative = $_.FullName.Substring((Join-Path $target 'schemas').Length + 1).Replace('\', '/')
  $digest = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
  "$relative`0$digest"
} | Sort-Object
$canonical = ($rows -join "`n") + "`n"
$treeHash = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData(
  [System.Text.Encoding]::UTF8.GetBytes($canonical))).ToLowerInvariant()
if ($treeHash -cne $treeSha256) { throw "Extracted FIXM schema tree digest mismatch." }

[pscustomobject]@{
  schema = "FIXM Core 4.3.0 / FF-ICE Message 1.1.0"
  source = $archiveUri
  archiveSha256 = $archiveHash
  schemaTreeSha256 = $treeHash
  schemaFiles = $schemaCount
  destination = $target
  note = "Official schema provisioning only. Structural validity is not flight-plan approval, flight clearance, legal applicability, or authority interoperability."
} | ConvertTo-Json -Depth 3
