# Generate-RSA-Keys.ps1 — Generate RSA key pair using OpenSSL
param(
    [ValidateSet("2048", "4096")]
    [string]$KeySize = "2048",

    [string]$OutDir = ".\keys"
)

$ErrorActionPreference = "Stop"

# Verify OpenSSL is available
if (-not (Get-Command openssl -ErrorAction SilentlyContinue)) {
    Write-Error "OpenSSL is not installed or not in PATH."
    exit 1
}

if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
}

Write-Host "Generating RSA-${KeySize} private key..."
openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:${KeySize}" -out "${OutDir}\rsa_private_key.pem" 2>$null
if ($LASTEXITCODE -ne 0) { Write-Error "Failed to generate private key."; exit 1 }

Write-Host "Extracting public key..."
openssl pkey -in "${OutDir}\rsa_private_key.pem" -pubout -out "${OutDir}\rsa_public_key.pem" 2>$null
if ($LASTEXITCODE -ne 0) { Write-Error "Failed to extract public key."; exit 1 }

Write-Host "Done."
Write-Host "  Private key: ${OutDir}\rsa_private_key.pem"
Write-Host "  Public key:  ${OutDir}\rsa_public_key.pem"
