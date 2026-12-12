param(
  [Parameter(Mandatory = $true)]
  [string] $Destination,
  [string] $SchemaArchivePath,
  [string] $SampleArchivePath
)

$ErrorActionPreference = "Stop"
$schemaArchiveUri = "https://www.financnasprava.sk/_img/pfsedit/Dokumenty_PFS/Infoservis/AVI/2023/2023.04.13_DPIXML_v1.0.zip"
$sampleArchiveUri = "https://www.financnasprava.sk/_img/pfsedit/Dokumenty_PFS/Infoservis/AVI/2023/2023.12.04_vzor_XML_DAC7_DPI.zip"
$schemaArchiveSha256 = "fde6e9ed4315db4a26fb96a09b7f68f7c5167bcb15163a0411e24d3adbf57611"
$sampleArchiveSha256 = "80b6e4bee8a056fc8d89e1ed5d616a28f6d15183c929c0d544f24552e9aa51e3"
$maximumArchiveBytes = 1MB
$maximumFileBytes = 2MB
$schemaFiles = [ordered]@{
  "DPIXML_v1.0.xsd" = "b618b5ac35b5fd52da51ee3f3249b4ca0cb97e6e8707165253cbce0b617c8e08"
  "isodpitypes_v1.0.xsd" = "188cf3ec0a7ff4e482851424b50802e6260514972e4f9c7fb5875c583f745b21"
  "oecddpitypes_v1.0.xsd" = "89a8915792eef3602805c302dff2c042235b6b356b07286441c096c91e1a29c0"
}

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

function Get-VerifiedArchiveBytes([string] $LocalPath, [string] $Uri, [string] $ExpectedHash) {
  if ($LocalPath) {
    $resolved = [System.IO.Path]::GetFullPath($LocalPath)
    if ((Get-Item -LiteralPath $resolved).Length -gt $maximumArchiveBytes) { throw "Archive exceeds its size limit." }
    $bytes = [System.IO.File]::ReadAllBytes($resolved)
  } else {
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $client = [System.Net.Http.HttpClient]::new($handler)
    $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
    $timeout = [System.Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(30))
    try {
      $response = $client.GetAsync($Uri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead,
        $timeout.Token).GetAwaiter().GetResult()
      try {
        if (-not $response.IsSuccessStatusCode) { throw "Official archive request failed with HTTP $([int]$response.StatusCode)." }
        if ($response.Content.Headers.ContentLength -gt $maximumArchiveBytes) { throw "Archive exceeds its size limit." }
        $stream = $response.Content.ReadAsStream($timeout.Token)
        try { $bytes = Read-BoundedBytes $stream $maximumArchiveBytes } finally { $stream.Dispose() }
      } finally { $response.Dispose() }
    } finally {
      $timeout.Dispose()
      $client.Dispose()
      $handler.Dispose()
    }
  }
  $actual = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
  if ($actual -cne $ExpectedHash) { throw "Official archive SHA-256 mismatch." }
  return ,$bytes
}

function Get-ZipBytes([byte[]] $Bytes, [string] $EntryName, [int] $Limit) {
  $memory = [System.IO.MemoryStream]::new($Bytes, $false)
  $zip = [System.IO.Compression.ZipArchive]::new($memory, [System.IO.Compression.ZipArchiveMode]::Read, $false)
  try {
    $entry = $zip.GetEntry($EntryName)
    if ($null -eq $entry -or $entry.Length -gt $Limit) { throw "Expected archive member missing or oversized: $EntryName" }
    $stream = $entry.Open()
    try { return ,(Read-BoundedBytes $stream $Limit) } finally { $stream.Dispose() }
  } finally { $zip.Dispose(); $memory.Dispose() }
}

Add-Type -AssemblyName System.IO.Compression
$schemaArchive = Get-VerifiedArchiveBytes $SchemaArchivePath $schemaArchiveUri $schemaArchiveSha256
$sampleArchive = Get-VerifiedArchiveBytes $SampleArchivePath $sampleArchiveUri $sampleArchiveSha256
$content = @{}
foreach ($name in $schemaFiles.Keys) {
  $bytes = Get-ZipBytes $schemaArchive $name $maximumFileBytes
  $actual = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
  if ($actual -cne $schemaFiles[$name]) { throw "Schema member SHA-256 mismatch: $name" }
  $content[$name] = $bytes
}
$sampleMemory = [System.IO.MemoryStream]::new($sampleArchive, $false)
$sampleZip = [System.IO.Compression.ZipArchive]::new($sampleMemory, [System.IO.Compression.ZipArchiveMode]::Read, $false)
try {
  $sampleEntry = @($sampleZip.Entries | Where-Object { $_.FullName.EndsWith(".xml", [StringComparison]::OrdinalIgnoreCase) -and $_.FullName.Contains("OECD1", [StringComparison]::Ordinal) })
  if ($sampleEntry.Count -ne 1 -or $sampleEntry[0].Length -gt $maximumFileBytes) { throw "Official OECD1 sample is missing or ambiguous." }
  $input = $sampleEntry[0].Open()
  try { $content["dac7-example-oecd1.xml"] = Read-BoundedBytes $input $maximumFileBytes } finally { $input.Dispose() }
} finally { $sampleZip.Dispose(); $sampleMemory.Dispose() }

$target = [System.IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $target -PathType Leaf) { throw "Destination is a file." }
if ((Test-Path -LiteralPath $target -PathType Container) -and @(Get-ChildItem -LiteralPath $target -Force).Count -gt 0) {
  throw "Destination must be new or empty; existing content is never overwritten."
}
New-Item -ItemType Directory -Path $target -Force | Out-Null
foreach ($name in $content.Keys) {
  $filePath = Join-Path $target $name
  $handle = [System.IO.File]::Open($filePath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write,
    [System.IO.FileShare]::None)
  try { $handle.Write($content[$name], 0, $content[$name].Length) } finally { $handle.Dispose() }
}
[pscustomobject]@{
  schema = "DAC7 DPI OECD XML schema v1.0 as published by Slovak Financial Administration"
  jurisdiction = "SK"
  schemaArchiveSha256 = $schemaArchiveSha256
  sampleArchiveSha256 = $sampleArchiveSha256
  destination = $target
  note = "Pinned national-source technical snapshot; not a universal EU domestic filing format or legal applicability determination."
} | ConvertTo-Json -Depth 3
