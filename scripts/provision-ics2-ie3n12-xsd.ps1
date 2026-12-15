param(
  [Parameter(Mandatory = $true)]
  [string] $Destination,
  [string] $ArchivePath
)

$ErrorActionPreference = "Stop"
$archiveUri = "https://www.bmf.gv.at/dam/jcr%3A1afcf07c-6eec-4573-8f0d-0c4b3b96e595/IE3-XSDs.2025-05-06-14-28-51.zip"
$archiveSha256 = "7b8d5f0b58627504f5d7b0ce0dba43e816d1d3c3bb0fcc70b55326f7bf7daf64"
$maximumArchiveBytes = 20MB
$maximumSchemaBytes = 4MB
$files = [ordered]@{
  "IE3F10.xsd" = "d1928949e01bf9a3252a9d2ecb1b10fae29c06051fe65723cf66a8bca0518a09"
  "IE3N12.xsd" = "596c180c412c4829c38da660222183d31bf4f9aab7c2b77e83833a0b66d6a962"
  "ctypes.xsd" = "88c6dcd0ae361bec5ad9545c25b963b7ac9345b6e7ffcee3d833715ecefb20bf"
  "htypes.xsd" = "8e26629680c8f548bac13a4d091a2b2ba2512a691ad693a3433c92694a440481"
  "stypes.xsd" = "7b2c3996f5d48a7f8c2ba61011c63994e3784384d271390979fa6725dbd97d8a"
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
  } finally {
    $output.Dispose()
  }
}

if ($ArchivePath) {
  $archivePathFull = [System.IO.Path]::GetFullPath($ArchivePath)
  if ((Get-Item -LiteralPath $archivePathFull).Length -gt $maximumArchiveBytes) { throw "Schema archive exceeds its size limit." }
  $archiveBytes = [System.IO.File]::ReadAllBytes($archivePathFull)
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
      if (-not $response.IsSuccessStatusCode) { throw "Official schema archive request failed with HTTP $([int]$response.StatusCode)." }
      if ($response.Content.Headers.ContentLength -gt $maximumArchiveBytes) { throw "Official schema archive exceeds its size limit." }
      $stream = $response.Content.ReadAsStream($timeout.Token)
      try { $archiveBytes = Read-BoundedBytes $stream $maximumArchiveBytes } finally { $stream.Dispose() }
    } finally { $response.Dispose() }
  } finally {
    $timeout.Dispose()
    $client.Dispose()
    $handler.Dispose()
  }
}

if ($archiveBytes.Length -eq 0 -or $archiveBytes.Length -gt $maximumArchiveBytes) { throw "Official schema archive is empty or oversized." }
$actualArchiveHash = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($archiveBytes)).ToLowerInvariant()
if ($actualArchiveHash -cne $archiveSha256) { throw "Official schema archive SHA-256 mismatch." }

$content = @{}
$archiveStream = [System.IO.MemoryStream]::new($archiveBytes, $false)
$zip = [System.IO.Compression.ZipArchive]::new($archiveStream, [System.IO.Compression.ZipArchiveMode]::Read, $false)
try {
  foreach ($name in $files.Keys) {
    $entry = $zip.GetEntry("IE3-XSDs/V3/$name")
    if ($null -eq $entry -or $entry.Length -gt $maximumSchemaBytes) { throw "Expected V3 schema member is missing or oversized: $name" }
    $input = $entry.Open()
    try { $bytes = Read-BoundedBytes $input $maximumSchemaBytes } finally { $input.Dispose() }
    $actual = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
    if ($actual -cne $files[$name]) { throw "V3 schema member SHA-256 mismatch: $name" }
    $content[$name] = $bytes
  }
} finally {
  $zip.Dispose()
  $archiveStream.Dispose()
}

$target = [System.IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $target -PathType Leaf) { throw "Destination is a file." }
if ((Test-Path -LiteralPath $target -PathType Container) -and @(Get-ChildItem -LiteralPath $target -Force).Count -gt 0) {
  throw "Destination must be new or empty; existing content is never overwritten."
}
New-Item -ItemType Directory -Path $target -Force | Out-Null
foreach ($name in $files.Keys) {
  $path = Join-Path $target $name
  $handle = [System.IO.File]::Open($path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write,
    [System.IO.FileShare]::None)
  try { $handle.Write($content[$name], 0, $content[$name].Length) } finally { $handle.Dispose() }
}

[pscustomobject]@{
  schema = "ICS2 IE3F10 and IE3N12 namespace release V3"
  archiveSha256 = $actualArchiveHash
  destination = $target
  files = @($files.Keys | ForEach-Object { [pscustomobject]@{ name = $_; sha256 = $files[$_] } })
  note = "Official message XSD provisioning only; the schema snapshot is not a claim of full current CFSS/HTI v3.20 conformance or authority interoperability."
} | ConvertTo-Json -Depth 4
