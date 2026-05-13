# Run-CrossLangTests.ps1
# Comprehensive cross-language compatibility tests for Encderypto.
# Tests every (source, target) language pair for RSA and EC encrypt/decrypt and sign/verify.
#
# Prerequisites: node, python, javac/java, openssl must be in PATH.
# Python needs: pip install cryptography

param(
    [string]$TestDir = "$PSScriptRoot\_testrun"
)

$ErrorActionPreference = "Continue"
$script:passed = 0
$script:failed = 0
$script:errors = @()

# Auto-detect OpenSSL from Git if not in PATH
if (-not (Get-Command openssl -ErrorAction SilentlyContinue)) {
    $gitOpenSSL = "C:\Program Files\Git\mingw64\bin"
    if (Test-Path "$gitOpenSSL\openssl.exe") {
        $env:PATH = "$gitOpenSSL;$env:PATH"
        Write-Host "  (Using OpenSSL from Git: $gitOpenSSL)" -ForegroundColor DarkGray
    } else {
        Write-Host "ERROR: openssl not found. Install OpenSSL or Git for Windows." -ForegroundColor Red
        exit 1
    }
}

# ── Helpers ──────────────────────────────────────────────────────────────────

function Write-TestHeader($text) {
    Write-Host "`n=== $text ===" -ForegroundColor Cyan
}

function Write-Pass($text) {
    $script:passed++
    Write-Host "  PASS  $text" -ForegroundColor Green
}

function Write-Fail($text, $detail) {
    $script:failed++
    $script:errors += "$text : $detail"
    Write-Host "  FAIL  $text" -ForegroundColor Red
    if ($detail) { Write-Host "        $detail" -ForegroundColor DarkRed }
}

# Detect python command (py launcher on Windows, python elsewhere)
$script:pythonCmd = if (Get-Command py -ErrorAction SilentlyContinue) { "py" }
                    elseif (Get-Command python3 -ErrorAction SilentlyContinue) { "python3" }
                    else { "python" }

# Detect javac/java
if (-not (Get-Command javac -ErrorAction SilentlyContinue)) {
    @("C:\Program Files\Java\jdk1.8.0_281\bin",
      "C:\Program Files\Java\jdk1.8.0_333\bin",
      "C:\Program Files\Java\jdk-17\bin") | ForEach-Object {
        if ((Test-Path "$_\javac.exe") -and -not (Get-Command javac -ErrorAction SilentlyContinue)) {
            $env:PATH = "$_;$env:PATH"
            Write-Host "  (Using JDK from: $_)" -ForegroundColor DarkGray
        }
    }
}

function Invoke-Helper($lang, [string[]]$helperArgs) {
    $helpersDir = "$PSScriptRoot\helpers"
    switch ($lang) {
        "js"     { $out = & node "$helpersDir\js-helper.js" @helperArgs 2>&1 }
        "python" { $out = & $script:pythonCmd "$helpersDir\py_helper.py" @helperArgs 2>&1 }
        "java"   { $out = & java -cp $helpersDir JavaHelper @helperArgs 2>&1 }
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Helper $lang failed (exit $LASTEXITCODE): $out"
    }
    return $out
}

# ── Setup ────────────────────────────────────────────────────────────────────

Write-TestHeader "Setup"

# Clean and create test directory
if (Test-Path $TestDir) { Remove-Item -Recurse -Force $TestDir }
New-Item -ItemType Directory -Force $TestDir | Out-Null

$keysDir   = "$TestDir\keys"
$dataDir   = "$TestDir\data"
$outputDir = "$TestDir\output"
New-Item -ItemType Directory -Force $keysDir, $dataDir, $outputDir | Out-Null

# Generate RSA keys
Write-Host "  Generating RSA-2048 key pair..."
$ErrorActionPreference = "SilentlyContinue"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$keysDir\rsa_private.pem" 2>&1 | Out-Null
openssl pkey -in "$keysDir\rsa_private.pem" -pubout -out "$keysDir\rsa_public.pem" 2>&1 | Out-Null
$ErrorActionPreference = "Continue"
if (-not (Test-Path "$keysDir\rsa_public.pem")) { Write-Host "ERROR: RSA key generation failed" -ForegroundColor Red; exit 1 }

# Generate EC keys
Write-Host "  Generating EC P-256 key pair..."
$ErrorActionPreference = "SilentlyContinue"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$keysDir\ec_private.pem" 2>&1 | Out-Null
openssl pkey -in "$keysDir\ec_private.pem" -pubout -out "$keysDir\ec_public.pem" 2>&1 | Out-Null
$ErrorActionPreference = "Continue"
if (-not (Test-Path "$keysDir\ec_public.pem")) { Write-Host "ERROR: EC key generation failed" -ForegroundColor Red; exit 1 }

# Create test data
$testPlaintext = "Hello from Encderypto cross-language test!"
Set-Content -Path "$dataDir\plaintext.txt" -Value $testPlaintext -NoNewline -Encoding UTF8

# Compile Java helper
Write-Host "  Compiling Java helper..."
javac "$PSScriptRoot\helpers\JavaHelper.java" -d "$PSScriptRoot\helpers"
if ($LASTEXITCODE -ne 0) { Write-Host "ERROR: Failed to compile JavaHelper.java" -ForegroundColor Red; exit 1 }

Write-Host "  Setup complete." -ForegroundColor Green

# ── Language list ────────────────────────────────────────────────────────────

$languages = @("js", "python", "java")

# ── RSA Encrypt/Decrypt Tests ────────────────────────────────────────────────

Write-TestHeader "RSA Encrypt/Decrypt (all language pairs)"

foreach ($encLang in $languages) {
    foreach ($decLang in $languages) {
        $label = "RSA: $encLang encrypts -> $decLang decrypts"
        $ctFile = "$outputDir\rsa_ct_${encLang}.txt"
        $ptFile = "$outputDir\rsa_pt_${encLang}_${decLang}.txt"
        try {
            Invoke-Helper $encLang @("rsa-encrypt", "$keysDir\rsa_public.pem", "$dataDir\plaintext.txt", $ctFile)
            Invoke-Helper $decLang @("rsa-decrypt", "$keysDir\rsa_private.pem", $ctFile, $ptFile)
            $result = Get-Content $ptFile -Raw -Encoding UTF8
            if ($result -eq $testPlaintext) {
                Write-Pass $label
            } else {
                Write-Fail $label "Decrypted text mismatch: got '$result'"
            }
        } catch {
            Write-Fail $label $_.Exception.Message
        }
    }
}

# ── EC Encrypt/Decrypt Tests ─────────────────────────────────────────────────

Write-TestHeader "EC Encrypt/Decrypt (all language pairs)"

foreach ($encLang in $languages) {
    foreach ($decLang in $languages) {
        $label = "EC: $encLang encrypts -> $decLang decrypts"
        $ctFile = "$outputDir\ec_ct_${encLang}.txt"
        $ptFile = "$outputDir\ec_pt_${encLang}_${decLang}.txt"
        try {
            Invoke-Helper $encLang @("ec-encrypt", "$keysDir\ec_public.pem", "$dataDir\plaintext.txt", $ctFile)
            Invoke-Helper $decLang @("ec-decrypt", "$keysDir\ec_private.pem", $ctFile, $ptFile)
            $result = Get-Content $ptFile -Raw -Encoding UTF8
            if ($result -eq $testPlaintext) {
                Write-Pass $label
            } else {
                Write-Fail $label "Decrypted text mismatch: got '$result'"
            }
        } catch {
            Write-Fail $label $_.Exception.Message
        }
    }
}

# ── RSA Sign/Verify Tests ───────────────────────────────────────────────────

Write-TestHeader "RSA Sign/Verify (all language pairs)"

foreach ($signLang in $languages) {
    $sigFile = "$outputDir\rsa_sig_${signLang}.txt"
    try {
        Invoke-Helper $signLang @("rsa-sign", "$keysDir\rsa_private.pem", "$dataDir\plaintext.txt", $sigFile)
    } catch {
        Write-Fail "RSA sign ($signLang)" $_.Exception.Message
        continue
    }

    foreach ($verLang in $languages) {
        $label = "RSA: $signLang signs -> $verLang verifies"
        try {
            $result = Invoke-Helper $verLang @("rsa-verify", "$keysDir\rsa_public.pem", "$dataDir\plaintext.txt", $sigFile)
            $resultStr = ($result | Out-String).Trim()
            if ($resultStr -eq "true") {
                Write-Pass $label
            } else {
                Write-Fail $label "Verification returned: $resultStr"
            }
        } catch {
            Write-Fail $label $_.Exception.Message
        }
    }
}

# ── EC Sign/Verify Tests ────────────────────────────────────────────────────

Write-TestHeader "EC Sign/Verify (all language pairs)"

foreach ($signLang in $languages) {
    $sigFile = "$outputDir\ec_sig_${signLang}.txt"
    try {
        Invoke-Helper $signLang @("ec-sign", "$keysDir\ec_private.pem", "$dataDir\plaintext.txt", $sigFile)
    } catch {
        Write-Fail "EC sign ($signLang)" $_.Exception.Message
        continue
    }

    foreach ($verLang in $languages) {
        $label = "EC: $signLang signs -> $verLang verifies"
        try {
            $result = Invoke-Helper $verLang @("ec-verify", "$keysDir\ec_public.pem", "$dataDir\plaintext.txt", $sigFile)
            $resultStr = ($result | Out-String).Trim()
            if ($resultStr -eq "true") {
                Write-Pass $label
            } else {
                Write-Fail $label "Verification returned: $resultStr"
            }
        } catch {
            Write-Fail $label $_.Exception.Message
        }
    }
}

# ── Tampered Data Tests (negative cases) ─────────────────────────────────────

Write-TestHeader "Negative Tests (tampered data should fail verification)"

$tamperedFile = "$dataDir\tampered.txt"
Set-Content -Path $tamperedFile -Value "TAMPERED DATA" -NoNewline -Encoding UTF8

foreach ($lang in $languages) {
    # RSA: sign with real data, verify with tampered
    $sigFile = "$outputDir\rsa_sig_${lang}.txt"
    if (Test-Path $sigFile) {
        foreach ($verLang in $languages) {
            $label = "RSA tamper: $lang sig + $verLang verify (should be false)"
            try {
                $result = Invoke-Helper $verLang @("rsa-verify", "$keysDir\rsa_public.pem", $tamperedFile, $sigFile)
                $resultStr = ($result | Out-String).Trim()
                if ($resultStr -eq "false") {
                    Write-Pass $label
                } else {
                    Write-Fail $label "Expected false, got: $resultStr"
                }
            } catch {
                Write-Fail $label $_.Exception.Message
            }
        }
    }

    # EC: sign with real data, verify with tampered
    $sigFile = "$outputDir\ec_sig_${lang}.txt"
    if (Test-Path $sigFile) {
        foreach ($verLang in $languages) {
            $label = "EC tamper: $lang sig + $verLang verify (should be false)"
            try {
                $result = Invoke-Helper $verLang @("ec-verify", "$keysDir\ec_public.pem", $tamperedFile, $sigFile)
                $resultStr = ($result | Out-String).Trim()
                if ($resultStr -eq "false") {
                    Write-Pass $label
                } else {
                    Write-Fail $label "Expected false, got: $resultStr"
                }
            } catch {
                Write-Fail $label $_.Exception.Message
            }
        }
    }
}

# ── Summary ──────────────────────────────────────────────────────────────────

Write-Host "`n" -NoNewline
Write-Host "============================================" -ForegroundColor White
Write-Host "  RESULTS: $($script:passed) passed, $($script:failed) failed" -ForegroundColor $(if ($script:failed -eq 0) { "Green" } else { "Red" })
Write-Host "============================================" -ForegroundColor White

if ($script:errors.Count -gt 0) {
    Write-Host "`nFailures:" -ForegroundColor Red
    foreach ($err in $script:errors) {
        Write-Host "  - $err" -ForegroundColor DarkRed
    }
}

# Cleanup
Write-Host "`nTest artifacts in: $TestDir"
exit $script:failed
