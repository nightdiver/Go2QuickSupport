param(
    [string]$Repository = "nightdiver/Go2QuickSupport",
    [string]$Fqdn = "go2quicksupport.go2tec.it"
)

$ErrorActionPreference = "Stop"

function New-RandomSecret {
    $bytes = New-Object byte[] 32
    $generator = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $generator.GetBytes($bytes)
    } finally {
        $generator.Dispose()
    }
    return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

$ingestToken = New-RandomSecret
$adminPassword = New-RandomSecret
$destination = Join-Path $PSScriptRoot ".env.deploy"
$encoding = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllLines(
    $destination,
    @(
        "AUDIT_FQDN=$Fqdn",
        "AUDIT_INGEST_TOKEN=$ingestToken",
        "AUDIT_ADMIN_PASSWORD=$adminPassword",
        "AUDIT_RETENTION_DAYS=180"
    ),
    $encoding
)

if (Get-Command gh -ErrorAction SilentlyContinue) {
    $ingestToken | gh secret set GO2QS_AUDIT_TOKEN --repo $Repository
    gh variable set GO2QS_AUDIT_BASE_URL --repo $Repository --body "https://$Fqdn"
}

Write-Output "Configurazione creata in $destination"
Write-Output "La password amministrativa e conservata solo nel file locale ignorato da Git."
