param([Parameter(Mandatory = $true)][string]$Destination)
$ErrorActionPreference = 'Stop'
$url = 'https://ich.org/wp-content/uploads/2026/11/IG_Complete_Package_v1_11_1.zip'
$archiveHash = 'A3E3F4E2FBEC61ABEC6A3166CB96CC8236F496B08554F71FF661E4AE8172FF72'
$treeHash = '5d0a6bf87530038448cd8c1e8a1a0f015d5c1247802e879f23711713dc7143a6'
$destination = [IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $destination) { throw 'Destination must not exist; refusing to overwrite files.' }
[IO.Directory]::CreateDirectory($destination) | Out-Null
$archive = Join-Path $destination 'ICH_E2B_R3_1.11.zip'
try {
    Invoke-WebRequest -Uri $url -TimeoutSec 60 -OutFile $archive
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $archiveHash) {
        throw 'Official ICH package SHA-256 mismatch.'
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($archive)
    try {
        $prefix = '4_ICH_ICSR_Schema_Files/'
        $entries = @($zip.Entries | Where-Object { $_.FullName.StartsWith($prefix) -and $_.FullName.EndsWith('.xsd') })
        if ($entries.Count -ne 167) { throw 'Unexpected ICH XSD file count.' }
        $total = 0L
        foreach ($entry in $entries) {
            $relative = $entry.FullName.Substring($prefix.Length)
            if ($relative.Contains('..') -or $relative.StartsWith('/') -or $relative.Contains('\')) {
                throw 'Unsafe path in official ICH archive.'
            }
            $total += $entry.Length
            if ($total -gt 100MB) { throw 'Official ICH schema set exceeds the configured bound.' }
            $target = Join-Path (Join-Path $destination 'schemas') $relative
            [IO.Directory]::CreateDirectory((Split-Path -Parent $target)) | Out-Null
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target, $false)
        }
        $tree = Join-Path $destination 'schemas'
        $files = @(Get-ChildItem -LiteralPath $tree -Recurse -Filter '*.xsd' | Sort-Object { $_.FullName.Substring($tree.Length + 1).Replace('\', '/').ToLowerInvariant() })
        $rows = foreach ($file in $files) {
            $relative = $file.FullName.Substring($tree.Length + 1).Replace('\', '/')
            $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            "$relative`0$hash"
        }
        $content = [Text.UTF8Encoding]::new($false).GetBytes(($rows -join "`n") + "`n")
        $actualTreeHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($content)).ToLowerInvariant()
        if ($actualTreeHash -ne $treeHash) { throw 'Official ICH schema tree digest mismatch.' }
        if (-not (Test-Path -LiteralPath (Join-Path $tree 'multicacheschemas/MCCI_IN200100UV01.xsd')) -or
            -not (Test-Path -LiteralPath (Join-Path $tree 'multicacheschemas/MCCI_IN200101UV01.xsd'))) {
            throw 'Required ICSR or acknowledgement schema is missing.'
        }
        Write-Output "ICH E2B(R3) 1.11 schemas provisioned: $($files.Count) XSDs, tree $actualTreeHash"
        Write-Output "Source package retained for local official-reference tests: $archive"
    } finally { $zip.Dispose() }
} catch {
    Remove-Item -LiteralPath $destination -Recurse -Force -ErrorAction SilentlyContinue
    throw
}
