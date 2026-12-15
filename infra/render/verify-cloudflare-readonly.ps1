# Windows PowerShell 5.1. Reads only the current user's DPAPI-protected token.
$ErrorActionPreference = 'Stop'
$path = Join-Path $env:LOCALAPPDATA 'BESA-Credentials/cloudflare-readonly.dpapi'
if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
    '{"status":"CREDENTIAL_NOT_FOUND"}'
    exit 1
}
$secure = $null
$ptr = [IntPtr]::Zero
$headers = $null
try {
    $secure = ConvertTo-SecureString ([IO.File]::ReadAllText($path))
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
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
    $dns = Get-CfReadOnly "zones/$zoneId/dns_records?per_page=100"
    $dnssec = Get-CfReadOnly "zones/$zoneId/dnssec"
    $resources = @{}
    foreach ($item in @(@('workers', "accounts/$accountId/workers/scripts"),
                         @('pages', "accounts/$accountId/pages/projects"),
                         @('d1', "accounts/$accountId/d1/database"),
                         @('hyperdrive', "accounts/$accountId/hyperdrive/configs"))) {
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
    $token = $null
    $headers = $null
}
