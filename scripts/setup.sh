#!/usr/bin/env bash
# Prise en main de Hermès sur macOS / Linux (ou Git Bash / WSL sous Windows).
# Crée .env avec des secrets générés, puis génère les certificats HTTPS locaux.
# À lancer une seule fois :  ./scripts/setup.sh
set -euo pipefail
cd "$(dirname "$0")/.."

# 1. Fichier .env (jamais versionné) avec des secrets générés.
if [ -f .env ]; then
  echo "[=] .env existe déjà, on n'y touche pas."
else
  enc_key="1:$(openssl rand -base64 32)"
  cat > .env <<EOF
POSTGRES_USER=hermes_admin
POSTGRES_PASSWORD=$(openssl rand -hex 24)
POSTGRES_DB=hermes
APP_DB_USER=hermes_app
APP_DB_PASSWORD=$(openssl rand -hex 24)
ENCRYPTION_KEY=$enc_key
EOF
  echo "[+] .env créé avec des secrets générés (ENCRYPTION_KEY + mots de passe)."
fi

# 2. Certificats HTTPS locaux (mkcert) pour Caddy.
if command -v mkcert >/dev/null 2>&1; then
  mkdir -p caddy/certs
  if [ -f caddy/certs/localhost+2.pem ]; then
    echo "[=] Certificats déjà présents."
  else
    ( cd caddy/certs && mkcert localhost 127.0.0.1 ::1 >/dev/null 2>&1 )
    echo "[+] Certificats mkcert générés dans caddy/certs/."
  fi
  mkcert -install >/dev/null 2>&1 || true
  echo "[+] CA mkcert installée (cadenas vert sur https://localhost)."
  echo
  echo "[OK] Prêt. Lance :  docker compose up --build   puis ouvre https://localhost"
else
  echo "[!] mkcert absent -> pas de HTTPS de confiance."
  echo "    Mode HTTP simple (sans Caddy) :"
  echo "      APP_ENV=development docker compose up --build app db"
  echo "    puis ouvre  http://localhost:8000"
fi
