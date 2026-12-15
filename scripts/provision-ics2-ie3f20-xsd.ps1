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
  "IE3F20.xsd" = "bc1e0bd411925224b61c0ca001cd9c8059b1510c8e358b896c254b32a540a672"
  "IE3R01.xsd" = "7d86e9c0b4250da7f9926443dee1a076fea84d8f7312bbfa23e2c6dacebd0ed9"
  "IE3N01.xsd" = "661bd4aaaedfd7acff71a78a875280c3d9d523c56eb8fbd9e3508ce1cf637d36"
  "IE3N99.xsd" = "d5de2e6f402807e655d307f140cc002c345ea81c0ed655f6d7023ed068d98939"
  "IE3N03.xsd" = "0f487ff751db445e1656d08d8150b253b945919d9c607d1e60c1b61f2fef64ae"
  "IE3Q01.xsd" = "fa1f87bcc54104e93a0a45ca63a6fe0d0dfbfda2aaea396f9891239ed2765a96"
  "IE3N10.xsd" = "ca28a1830fa481051a81825c9ded1cac86b33718ab4c2ce1656f3f82b02d3da4"
  "IE3R07.xsd" = "9c15cbbd6af8175f899dcd7ae6b0bb3c6ea0e211ee915d25e1fa831616b4aef2"
  "IE3R08.xsd" = "d3c43c75c2c187a43ba2203e0a29cc96e18ee89f8424daaab5926ffd5328c283"
  "ctypes.xsd" = "9d3b685fe47089da7b33c55441dceff6d6576dc1042f46a5bb48803c8b5a68f2"
  "htypes.xsd" = "ee4b2d42f701281d2411d093bc05fa7d5d3c0db3e281218a7d8a52a6b6379043"
  "stypes.xsd" = "b8828a266edd10459f3e56228f665e85a38d79b2dd68a6884e410810ce6f8f91"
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

if ($archiveBytes.Length -eq 0 -or $archiveBytes.Length -gt $maximumArchiveBytes) {
  throw "Schema archive is empty or exceeds its size limit."
}
$actualArchiveHash = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($archiveBytes)).ToLowerInvariant()
if ($actualArchiveHash -cne $archiveSha256) { throw "Official schema archive SHA-256 mismatch." }

$content = @{}
$archiveStream = [System.IO.MemoryStream]::new($archiveBytes, $false)
$zip = [System.IO.Compression.ZipArchive]::new($archiveStream, [System.IO.Compression.ZipArchiveMode]::Read, $false)
try {
  foreach ($name in $files.Keys) {
    $entry = $zip.GetEntry("IE3-XSDs/V2/$name")
    if ($null -eq $entry -or $entry.Length -gt $maximumSchemaBytes) { throw "Expected schema member is missing or oversized: $name" }
    $input = $entry.Open()
    try { $bytes = Read-BoundedBytes $input $maximumSchemaBytes } finally { $input.Dispose() }
    $actual = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
    if ($actual -cne $files[$name]) { throw "Schema member SHA-256 mismatch: $name" }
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
  schema = "ICS2 air IE3F20 and selected response/notification schemas / namespace release V2"
  archiveSha256 = $actualArchiveHash
  destination = $target
  files = @($files.Keys | ForEach-Object { [pscustomobject]@{ name = $_; sha256 = $files[$_] } })
  note = "Local structural schema provisioning only; no official self-conformance or authority interoperability is implied."
} | ConvertTo-Json -Depth 4
