# Prise en main de Hermès sur Windows (PowerShell).
# Cree .env avec des secrets generes, puis genere les certificats HTTPS locaux.
# A lancer une seule fois :  ./scripts/setup.ps1
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

function New-HexSecret([int]$n) {
    $b = New-Object byte[] $n
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    ($b | ForEach-Object { $_.ToString("x2") }) -join ""
}

# 1. Fichier .env (jamais versionne) avec des secrets generes.
if (Test-Path ".env") {
    Write-Host "[=] .env existe deja, on n'y touche pas."
} else {
    $enc = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($enc)
    $encKey = "1:" + [Convert]::ToBase64String($enc)
    @"
POSTGRES_USER=hermes_admin
POSTGRES_PASSWORD=$(New-HexSecret 24)
POSTGRES_DB=hermes
APP_DB_USER=hermes_app
APP_DB_PASSWORD=$(New-HexSecret 24)
ENCRYPTION_KEY=$encKey
"@ | Set-Content -Encoding ascii ".env"
    Write-Host "[+] .env cree avec des secrets generes (ENCRYPTION_KEY + mots de passe)."
}

# 2. Certificats HTTPS locaux (mkcert) pour Caddy.
if (Get-Command mkcert -ErrorAction SilentlyContinue) {
    New-Item -ItemType Directory -Force -Path "caddy/certs" | Out-Null
    if (Test-Path "caddy/certs/localhost+2.pem") {
        Write-Host "[=] Certificats deja presents."
    } else {
        Push-Location "caddy/certs"
        mkcert localhost 127.0.0.1 ::1 | Out-Null
        Pop-Location
        Write-Host "[+] Certificats mkcert generes dans caddy/certs/."
    }
    mkcert -install | Out-Null
    Write-Host "[+] CA mkcert installee (cadenas vert sur https://localhost)."
    Write-Host ""
    Write-Host "[OK] Pret. Lance :  docker compose up --build   puis ouvre https://localhost"
} else {
    Write-Host "[!] mkcert absent -> pas de HTTPS de confiance."
    Write-Host "    Mode HTTP simple (sans Caddy) :"
    Write-Host '      $env:APP_ENV="development"; docker compose up --build app db'
    Write-Host "    puis ouvre  http://localhost:8000"
}
