# Windows PowerShell 5.1. Reads only the current user's DPAPI-protected token.
param([ValidateSet('dns','workers','inventory')][string]$Scope = 'dns', [switch]$AccountIdOnly)
$ErrorActionPreference = 'Stop'
$path = Join-Path $env:LOCALAPPDATA 'BESA/cloudflare-readonly.dpapi'
if ($Scope -eq 'workers') { $path = Join-Path $env:LOCALAPPDATA 'BESA/cloudflare-workers.dpapi' }
if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
    '{"status":"CREDENTIAL_NOT_FOUND"}'
    exit 1
}
$secure = $null
$ptr = [IntPtr]::Zero
$headers = $null
$plainBytes = $null
try {
    $encoded = [IO.File]::ReadAllText($path).Trim()
    if ($encoded -match '^01000000d08c9ddf[0-9a-fA-F]+$' -and ($encoded.Length % 2) -eq 0) {
        Add-Type -AssemblyName System.Security
        $blob = New-Object byte[] ($encoded.Length / 2)
        for ($i = 0; $i -lt $blob.Length; $i++) {
            $blob[$i] = [Convert]::ToByte($encoded.Substring($i * 2, 2), 16)
        }
        $plainBytes = [Security.Cryptography.ProtectedData]::Unprotect($blob, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
        $token = [Text.Encoding]::UTF8.GetString($plainBytes).TrimEnd([char]0)
        if ($token -notmatch '^[A-Za-z0-9_-]{20,256}$') {
            $token = [Text.Encoding]::Unicode.GetString($plainBytes).TrimEnd([char]0)
        }
    } else {
        $secure = ConvertTo-SecureString $encoded
        $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
    }
    if ($token -notmatch '^[A-Za-z0-9_-]{20,256}$') { throw 'INVALID_TOKEN_FORMAT' }
    $headers = @{ Authorization = 'Bearer ' + $token }
    function Get-CfReadOnly([string]$pathPart) {
        try {
            $response = Invoke-RestMethod -Method Get -Uri ('https://api.cloudflare.com/client/v4/' + $pathPart) `
                -Headers $headers -MaximumRedirection 0 -TimeoutSec 20 -ErrorAction Stop
            if (-not $response.success) { return @{ status = 'API_REJECTED' } }
            return @{ status = 'VERIFIED'; result = $response.result }
        } catch {
            $status = 0
            if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
            return @{ status = 'REQUEST_FAILED'; httpStatus = $status }
        }
    }
    if ($Scope -eq 'workers' -or $Scope -eq 'inventory') {
        $accountId = $env:BESA_CF_ACCOUNT_ID
        if ($accountId -notmatch '^[a-f0-9]{32}$') { throw 'ACCOUNT_ID_REQUIRED' }
        $paths = @{ workers = "accounts/$accountId/workers/scripts" }
        if ($Scope -eq 'inventory') {
            $paths = @{ pages = "accounts/$accountId/pages/projects"; d1 = "accounts/$accountId/d1/database";
                hyperdrive = "accounts/$accountId/hyperdrive/configs"; containers = "accounts/$accountId/containers/applications";
                account = "accounts/$accountId" }
        }
        $resources = @{}
        foreach ($name in $paths.Keys) {
            $result = Get-CfReadOnly $paths[$name]
            $entry = @{ status = $result.status }
            if ($result.status -eq 'VERIFIED' -and $name -ne 'account') { $entry.countOnPage = @($result.result).Count }
            elseif ($result.httpStatus) { $entry.httpStatus = $result.httpStatus }
            $resources[$name] = $entry
        }
        @{ status = 'RESOURCE_READ_ATTEMPTED'; scope = $Scope; resources = $resources } | ConvertTo-Json -Depth 5 -Compress
        exit 0
    }
    $zones = Get-CfReadOnly 'zones?name=withbesa.com&per_page=50'
    if ($zones.status -ne 'VERIFIED') {
        @{ status = 'ZONE_LOOKUP_FAILED'; detail = $zones.status; httpStatus = $zones.httpStatus } | ConvertTo-Json -Compress
        exit 1
    }
    $zone = @($zones.result | Where-Object { $_.name -eq 'withbesa.com' })
    if ($zone.Count -ne 1 -or $zone[0].id -notmatch '^[a-f0-9]{32}$' -or
        $zone[0].account.id -notmatch '^[a-f0-9]{32}$') {
        '{"status":"ZONE_NOT_ACCESSIBLE"}'
        exit 1
    }
    $zoneId = $zone[0].id
    $accountId = $zone[0].account.id
    if ($AccountIdOnly) { $accountId; exit 0 }
    $dns = Get-CfReadOnly "zones/$zoneId/dns_records?per_page=100"
    $dnssec = Get-CfReadOnly "zones/$zoneId/dnssec"
    $resources = @{}
    foreach ($item in @()) {
        $result = Get-CfReadOnly $item[1]
        $entry = @{ status = $result.status }
        if ($result.status -eq 'VERIFIED') { $entry.countOnPage = @($result.result).Count }
        elseif ($result.httpStatus) { $entry.httpStatus = $result.httpStatus }
        $resources[$item[0]] = $entry
    }
    $dnsSummary = @{ status = $dns.status }
    if ($dns.status -eq 'VERIFIED') {
        $dnsSummary.countOnPage = @($dns.result).Count
        $dnsSummary.types = @($dns.result | Group-Object type | ForEach-Object { @{ type = $_.Name; count = $_.Count } })
        $mx = @($dns.result | Where-Object { $_.type -eq 'MX' -and $_.name -eq 'withbesa.com' })
        $txt = @($dns.result | Where-Object { $_.type -eq 'TXT' })
        $dnsSummary.mailChecks = @{
            zohoMx = (@($mx | Where-Object { $_.content.TrimEnd('.') -in @('mx.zoho.eu','mx2.zoho.eu','mx3.zoho.eu') }).Count -eq 3)
            spf = (@($txt | Where-Object { $_.name -eq 'withbesa.com' -and $_.content.Trim('"') -match '^v=spf1\s.*include:zohomail\.eu' }).Count -gt 0)
            dkim = (@($txt | Where-Object { $_.name -eq 'zmail._domainkey.withbesa.com' -and $_.content -match 'v=DKIM1' }).Count -gt 0)
            dmarc = (@($txt | Where-Object { $_.name -eq '_dmarc.withbesa.com' -and $_.content -match 'v=DMARC1' }).Count -gt 0)
        }
    } elseif ($dns.httpStatus) { $dnsSummary.httpStatus = $dns.httpStatus }
    $security = @{ status = $dnssec.status }
    if ($dnssec.status -eq 'VERIFIED') { $security.zoneStatus = $dnssec.result.status }
    elseif ($dnssec.httpStatus) { $security.httpStatus = $dnssec.httpStatus }
    @{ status = 'ZONE_VERIFIED'; domain = 'withbesa.com'; zoneStatus = $zone[0].status;
       dns = $dnsSummary; dnssec = $security; resources = $resources; launchStatus = 'FOUNDER_LOCKED' } | ConvertTo-Json -Depth 6 -Compress
} catch {
    '{"status":"CREDENTIAL_OR_REQUEST_FAILED"}'
    exit 1
} finally {
    if ($ptr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
    if ($secure) { $secure.Dispose() }
    if ($plainBytes) { [Array]::Clear($plainBytes, 0, $plainBytes.Length) }
    $encoded = $null
    $token = $null
    $headers = $null
}
