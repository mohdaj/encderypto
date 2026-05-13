# Generate-EC-Keys.ps1 — Generate Elliptic Curve key pair using OpenSSL
param(
    [ValidateSet("P-256", "P-384", "P-521")]
    [string]$Curve = "P-256",

    [string]$OutDir = ".\keys"
)

$ErrorActionPreference = "Stop"

# Verify OpenSSL is available
if (-not (Get-Command openssl -ErrorAction SilentlyContinue)) {
    Write-Error "OpenSSL is not installed or not in PATH."
    exit 1
}

# Map friendly curve names to OpenSSL names
$curveMap = @{
    "P-256" = "prime256v1"
    "P-384" = "secp384r1"
    "P-521" = "secp521r1"
}
$opensslCurve = $curveMap[$Curve]

if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
}

Write-Host "Generating EC (${Curve} / ${opensslCurve}) private key..."
openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:${opensslCurve}" -out "${OutDir}\ec_private_key.pem" 2>$null
if ($LASTEXITCODE -ne 0) { Write-Error "Failed to generate private key."; exit 1 }

Write-Host "Extracting public key..."
openssl pkey -in "${OutDir}\ec_private_key.pem" -pubout -out "${OutDir}\ec_public_key.pem" 2>$null
if ($LASTEXITCODE -ne 0) { Write-Error "Failed to extract public key."; exit 1 }

Write-Host "Done."
Write-Host "  Private key: ${OutDir}\ec_private_key.pem"
Write-Host "  Public key:  ${OutDir}\ec_public_key.pem"
