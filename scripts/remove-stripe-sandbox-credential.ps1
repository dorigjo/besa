$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -ne 5) { throw 'Run this command with Windows PowerShell 5.1' }
. (Join-Path $PSScriptRoot 'stripe-credential-manager.ps1')
[BesaStripeCredentialManager]::Delete($script:StripeQualificationCredentialTarget)
Write-Output '{"step":"credential-manager-delete","status":"PASS"}'
