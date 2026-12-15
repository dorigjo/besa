param(
  [Parameter(Mandatory = $true)]
  [string] $Destination
)

$ErrorActionPreference = "Stop"
$templateUri = "https://www.esma.europa.eu/sites/default/files/2026-04/AAR_reporting_templates.zip"
$instructionsUri = "https://www.esma.europa.eu/sites/default/files/2026-04/ESMA12-2121844265-5312_-_AAR_template_instructions.xlsx"
$templateHash = "aa2366d61e0c41bd25219e530ff8dcea81addf9c8fb1260068c05462fd6ea319"
$instructionsHash = "f2646b94fad809d7029e75f698d01fa029499f02fea35e1df3e32a10f9031401"
$files = @(
  "ESMA12-1406959660-3163 - ZZZXX_INFORM_ARREP_LEI-00000_YYYY-MM-DD.csv",
  "ESMA12-1406959660-3164 - ZZZXX_ACRISK_ARREP_LEI-00000_YYYY-MM-DD.csv",
  "ESMA12-1406959660-3165 - ZZZXX_OPCOND_ARREP_LEI-00000_YYYY-MM-DD.csv",
  "ESMA12-1406959660-3166 - ZZZXX_REPRES_ARREP_LEI-00000_YYYY-MM-DD.csv"
)

function Get-BoundedOfficialBytes([string] $Uri, [int] $Limit) {
  $handler = [System.Net.Http.HttpClientHandler]::new()
  $handler.AllowAutoRedirect = $false
  $client = [System.Net.Http.HttpClient]::new($handler)
  $client.Timeout = [TimeSpan]::FromSeconds(30)
  try {
    $response = $client.GetAsync($Uri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
    try {
      if (-not $response.IsSuccessStatusCode) { throw "Official ESMA download failed with HTTP $([int]$response.StatusCode)." }
      if ($response.Content.Headers.ContentLength -gt $Limit) { throw "Official ESMA artifact exceeds its size limit." }
      $stream = $response.Content.ReadAsStream()
      $output = [System.IO.MemoryStream]::new()
      try {
        $buffer = [byte[]]::new(8192)
        while (($count = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
          if ($output.Length + $count -gt $Limit) { throw "Official ESMA artifact exceeds its size limit." }
          $output.Write($buffer, 0, $count)
        }
        return ,$output.ToArray()
      } finally { $output.Dispose(); $stream.Dispose() }
    } finally { $response.Dispose() }
  } finally { $client.Dispose(); $handler.Dispose() }
}

function Get-Sha256([byte[]] $Bytes) {
  return [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

$templateBytes = Get-BoundedOfficialBytes $templateUri 5MB
$instructionsBytes = Get-BoundedOfficialBytes $instructionsUri 2MB
if ((Get-Sha256 $templateBytes) -cne $templateHash) { throw "ESMA AAR template archive SHA-256 mismatch." }
if ((Get-Sha256 $instructionsBytes) -cne $instructionsHash) { throw "ESMA AAR instructions SHA-256 mismatch." }

$destinationFull = [System.IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $destinationFull -PathType Leaf) { throw "Destination is a file." }
if ((Test-Path -LiteralPath $destinationFull -PathType Container) -and
    @(Get-ChildItem -LiteralPath $destinationFull -Force).Count -gt 0) {
  throw "Destination must be new or empty; existing content is never overwritten."
}

$archiveStream = [System.IO.MemoryStream]::new($templateBytes, $false)
$zip = [System.IO.Compression.ZipArchive]::new($archiveStream, [System.IO.Compression.ZipArchiveMode]::Read, $false)
$contents = @{}
try {
  foreach ($name in $files) {
    $entry = $zip.GetEntry($name)
    if ($null -eq $entry -or $entry.Length -gt 512KB) { throw "Expected ESMA template is missing or oversized: $name" }
    $input = $entry.Open()
    $output = [System.IO.MemoryStream]::new()
    try {
      $buffer = [byte[]]::new(8192)
      while (($count = $input.Read($buffer, 0, $buffer.Length)) -gt 0) {
        if ($output.Length + $count -gt 512KB) { throw "ESMA template exceeds its size limit: $name" }
        $output.Write($buffer, 0, $count)
      }
      $contents[$name] = $output.ToArray()
    } finally { $output.Dispose(); $input.Dispose() }
  }
} finally { $zip.Dispose(); $archiveStream.Dispose() }

New-Item -ItemType Directory -Path $destinationFull -Force | Out-Null
foreach ($name in $files) {
  $target = Join-Path $destinationFull $name
  $handle = [System.IO.File]::Open($target, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
  try { $handle.Write($contents[$name], 0, $contents[$name].Length) } finally { $handle.Dispose() }
}
[pscustomobject]@{
  schemaId = "EU_EMIR_ART7B_AAR_CSV_2026_04"
  templateArchiveSha256 = $templateHash
  instructionsSha256 = $instructionsHash
  destination = $destinationFull
  files = $files
  note = "Official template structure provisioned locally. This is not a reportability decision, competent-authority submission, or acceptance result."
} | ConvertTo-Json -Depth 3
