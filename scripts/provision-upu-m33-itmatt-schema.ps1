param(
  [Parameter(Mandatory = $true)]
  [string] $Destination,
  [string] $ArchivePath
)

$ErrorActionPreference = "Stop"
$archiveUri = "https://www.upu.int/getmedia/88284f7d-7634-43f2-8b96-0a8e57143851/upuEdiMessagingXmlSchemasAndExamplesEn"
$archiveSha256 = "6b7e01cfb5b5a8fdb229372c6e4254c69ce8e66458b54b9e557e463648a55421"
$schemaName = "M33_ITMATT_all_in_one_strict_schema.xsd"
$schemaSha256 = "eef9b5baf256dca4e6a99a6ac468ae7c8b4b88cd774f27ecbe59b3141838f271"
$sampleName = "m33-13_itmatt_1_6_0_example.xml"
$sampleSha256 = "b1b164504fa4a69dd5568cf64cd2e7a6bf7f667471c0ec848093369c306c8e39"
$maximumArchiveBytes = 20MB
$maximumMemberBytes = 2MB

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
  $resolvedArchivePath = [System.IO.Path]::GetFullPath($ArchivePath)
  if ((Get-Item -LiteralPath $resolvedArchivePath).Length -gt $maximumArchiveBytes) {
    throw "UPU archive exceeds its size limit."
  }
  $archive = [System.IO.File]::ReadAllBytes($resolvedArchivePath)
} else {
  $handler = [System.Net.Http.HttpClientHandler]::new()
  $handler.AllowAutoRedirect = $false
  $client = [System.Net.Http.HttpClient]::new($handler)
  $timeout = [System.Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(30))
  try {
    $response = $client.GetAsync($archiveUri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead,
      $timeout.Token).GetAwaiter().GetResult()
    try {
      if (-not $response.IsSuccessStatusCode) { throw "UPU archive request failed with HTTP $([int]$response.StatusCode)." }
      if ($response.Content.Headers.ContentLength -gt $maximumArchiveBytes) { throw "UPU archive exceeds its size limit." }
      $stream = $response.Content.ReadAsStream($timeout.Token)
      try { $archive = Read-BoundedBytes $stream $maximumArchiveBytes } finally { $stream.Dispose() }
    } finally { $response.Dispose() }
  } finally {
    $timeout.Dispose()
    $client.Dispose()
    $handler.Dispose()
  }
}

if ($archive.Length -gt $maximumArchiveBytes) { throw "UPU archive exceeds its size limit." }
$archiveDigest = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($archive)).ToLowerInvariant()
if ($archiveDigest -cne $archiveSha256) { throw "UPU archive SHA-256 mismatch." }

Add-Type -AssemblyName System.IO.Compression
$memory = [System.IO.MemoryStream]::new($archive, $false)
$zip = [System.IO.Compression.ZipArchive]::new($memory, [System.IO.Compression.ZipArchiveMode]::Read, $false)
try {
  $root = "upuEdiMessagingXmlSchemasAndExamplesEn/"
  $contents = @{}
  foreach ($item in @(@($schemaName, $schemaSha256), @($sampleName, $sampleSha256))) {
    $entry = $zip.GetEntry($root + $item[0])
    if ($null -eq $entry -or $entry.Length -gt $maximumMemberBytes) { throw "Expected UPU member missing or oversized: $($item[0])" }
    $input = $entry.Open()
    try { $bytes = Read-BoundedBytes $input $maximumMemberBytes } finally { $input.Dispose() }
    $digest = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
    if ($digest -cne $item[1]) { throw "UPU member SHA-256 mismatch: $($item[0])" }
    $contents[$item[0]] = $bytes
  }
} finally { $zip.Dispose(); $memory.Dispose() }

$target = [System.IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $target -PathType Leaf) { throw "Destination is a file." }
if ((Test-Path -LiteralPath $target -PathType Container) -and @(Get-ChildItem -LiteralPath $target -Force).Count -gt 0) {
  throw "Destination must be new or empty; existing content is never overwritten."
}
New-Item -ItemType Directory -Path $target -Force | Out-Null
foreach ($name in $contents.Keys) {
  $filePath = Join-Path $target $name
  $handle = [System.IO.File]::Open($filePath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write,
    [System.IO.FileShare]::None)
  try { $handle.Write($contents[$name], 0, $contents[$name].Length) } finally { $handle.Dispose() }
}
[pscustomobject]@{
  schema = "UPU M33 ITMATT 1.6 strict all-in-one XML schema"
  archiveSha256 = $archiveSha256
  destination = $target
  note = "Operator-provisioned validation material; this script does not grant redistribution rights. ITMATT structural validity is not customs filing, EAD compliance, clearance or authority acceptance."
} | ConvertTo-Json -Depth 3
