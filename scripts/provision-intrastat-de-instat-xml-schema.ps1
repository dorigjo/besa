param(
  [Parameter(Mandatory = $true)]
  [string] $Destination,
  [string] $ArchivePath
)

$ErrorActionPreference = "Stop"
$archiveUri = "https://erhebungsportal.estatistik.de/Erhebungsportal/api/assets/files?downloadId=e9bdf11f6d194fb1a61844093381da3d"
$archiveSha256 = "0d38cbe30b99bdee3ac0bc86a14d80d45993b506382d3710ced9477e6bf30679"
$schemaName = "instat6.2.xsd"
$schemaSha256 = "77ac585bb748ba3191289a620555e51eddedf4b4e505ab10752deb6aa4a75712"
$maximumArchiveBytes = 2MB
$maximumSchemaBytes = 128KB

if ($ArchivePath) {
  $resolvedArchivePath = [System.IO.Path]::GetFullPath($ArchivePath)
  if ((Get-Item -LiteralPath $resolvedArchivePath).Length -gt $maximumArchiveBytes) {
    throw "Destatis XSD archive exceeds its size limit."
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
      if (-not $response.IsSuccessStatusCode) { throw "Destatis XSD request failed with HTTP $([int]$response.StatusCode)." }
      if ($response.Content.Headers.ContentLength -gt $maximumArchiveBytes) { throw "Destatis XSD archive exceeds its size limit." }
      $stream = $response.Content.ReadAsStream($timeout.Token)
      try {
        $memory = [System.IO.MemoryStream]::new()
        try {
          $buffer = [byte[]]::new(8192)
          while (($count = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            if ($memory.Length + $count -gt $maximumArchiveBytes) { throw "Destatis XSD archive exceeds its size limit." }
            $memory.Write($buffer, 0, $count)
          }
          $archive = $memory.ToArray()
        } finally { $memory.Dispose() }
      } finally { $stream.Dispose() }
    } finally { $response.Dispose() }
  } finally {
    $timeout.Dispose()
    $client.Dispose()
    $handler.Dispose()
  }
}

if ($archive.Length -gt $maximumArchiveBytes) { throw "Destatis XSD archive exceeds its size limit." }
$archiveDigest = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($archive)).ToLowerInvariant()
if ($archiveDigest -cne $archiveSha256) { throw "Destatis XSD archive SHA-256 mismatch." }

Add-Type -AssemblyName System.IO.Compression
$memory = [System.IO.MemoryStream]::new($archive, $false)
$zip = [System.IO.Compression.ZipArchive]::new($memory, [System.IO.Compression.ZipArchiveMode]::Read, $false)
try {
  $entry = $zip.GetEntry("xsd/$schemaName")
  if ($null -eq $entry -or $entry.Length -gt $maximumSchemaBytes) { throw "INSTAT/XML 6.2 schema is missing or oversized." }
  $input = $entry.Open()
  try {
    $schemaMemory = [System.IO.MemoryStream]::new()
    try {
      $buffer = [byte[]]::new(8192)
      while (($count = $input.Read($buffer, 0, $buffer.Length)) -gt 0) {
        if ($schemaMemory.Length + $count -gt $maximumSchemaBytes) { throw "INSTAT/XML 6.2 schema is oversized." }
        $schemaMemory.Write($buffer, 0, $count)
      }
      $schemaBytes = $schemaMemory.ToArray()
    } finally { $schemaMemory.Dispose() }
  } finally { $input.Dispose() }
} finally { $zip.Dispose(); $memory.Dispose() }

$schemaDigest = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($schemaBytes)).ToLowerInvariant()
if ($schemaDigest -cne $schemaSha256) { throw "INSTAT/XML 6.2 schema SHA-256 mismatch." }

$target = [System.IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $target -PathType Leaf) { throw "Destination is a file." }
if ((Test-Path -LiteralPath $target -PathType Container) -and @(Get-ChildItem -LiteralPath $target -Force).Count -gt 0) {
  throw "Destination must be new or empty; existing content is never overwritten."
}
New-Item -ItemType Directory -Path $target -Force | Out-Null
$schemaPath = Join-Path $target $schemaName
$handle = [System.IO.File]::Open($schemaPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write,
  [System.IO.FileShare]::None)
try { $handle.Write($schemaBytes, 0, $schemaBytes.Length) } finally { $handle.Dispose() }
[pscustomobject]@{
  schema = "INSTAT/XML 6.2 base XSD (Destatis operator-provisioned)"
  archiveSha256 = $archiveSha256
  schemaSha256 = $schemaSha256
  destination = $target
  note = "XSD validation is structural only; the German 2025 implementation guide requires additional national mandatory-field checks. No filing, acknowledgement or legal conclusion is performed."
} | ConvertTo-Json -Depth 3
