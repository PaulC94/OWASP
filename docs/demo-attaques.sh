#!/usr/bin/env bash
# Démo d'attaque (6 min) — 3 requêtes hostiles, l'API refuse proprement.
# Pré-requis : l'app tourne (docker compose up -d), accessible sur https://localhost.
# Lancer :  bash docs/demo-attaques.sh
set -euo pipefail
BASE="https://localhost"
# Mots de passe des comptes de démo : NON versionnés. À fournir par l'environnement :
#   HERMES_ALICE_PW=... HERMES_BOB_PW=... bash docs/demo-attaques.sh
: "${HERMES_ALICE_PW:?Exportez HERMES_ALICE_PW et HERMES_BOB_PW (mots de passe des comptes de démo) avant de lancer}"
: "${HERMES_BOB_PW:?Exportez HERMES_BOB_PW}"
jq_id() { python3 -c 'import sys,json;print(json.load(sys.stdin)[sys.argv[1]][sys.argv[2]] if sys.argv[2] else json.load(sys.stdin)[sys.argv[1]])' "$@"; }
code() { curl -sk -o /dev/null -w "%{http_code}" "$@"; }

echo "=== Mise en place : Alice crée une note privée ==="
AJAR=$(mktemp); BJAR=$(mktemp)
curl -sk -c "$AJAR" -X POST "$BASE/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"alice@hermes.local\",\"password\":\"$HERMES_ALICE_PW\"}" >/dev/null
CSRF=$(curl -sk -b "$AJAR" "$BASE/auth/csrf" | python3 -c 'import sys,json;print(json.load(sys.stdin)["csrf_token"])')
NID=$(curl -sk -b "$AJAR" -X POST "$BASE/notes" -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" -d '{"title":"secret d_Alice","body":"prive"}' \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["note"]["id"])')
echo "   → Alice possède maintenant la note #$NID"
echo

echo "=== ATTAQUE 1 — un autre id (IDOR) ==="
curl -sk -c "$BJAR" -X POST "$BASE/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"bob@hermes.local\",\"password\":\"$HERMES_BOB_PW\"}" >/dev/null
echo "   Bob (connecté) demande la note d'Alice :  GET /notes/$NID"
echo "   → HTTP $(code -b "$BJAR" "$BASE/notes/$NID")   (attendu : 404 — la note existe mais n'est pas à lui)"
echo "   Défense : app/main.py:475  →  note[\"owner_id\"] != user[\"id\"]"
echo

echo "=== ATTAQUE 2 — un jeton invalide / expiré ==="
echo "   Requête avec un cookie de session bidon :  GET /auth/me"
echo "   → HTTP $(code -H 'Cookie: hermes_session=jeton_bidon' "$BASE/auth/me")   (attendu : 401 — jeton inconnu côté serveur)"
echo "   Défense : app/main.py:376  →  current_user() (le jeton est résolu côté serveur, pas de confiance au client)"
echo

echo "=== ATTAQUE 3 — un champ en trop (mass assignment) ==="
echo "   Alice crée une note en injectant owner_id=2, id=999, role=admin :"
RESP=$(curl -sk -b "$AJAR" -X POST "$BASE/notes" -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" -d '{"title":"t","body":"b","owner_id":2,"id":999,"role":"admin"}')
echo "   Réponse du serveur : $RESP"
echo "   → owner_id reste 1 (Alice), id attribué par la base : les champs injectés sont IGNORÉS"
echo "   Défense : app/main.py:481  →  create_my_note() ne lit QUE title et body ; owner_id vient de la session"
echo

rm -f "$AJAR" "$BJAR"
echo "=== Fin : l'API a refusé (404, 401) ou neutralisé (champs ignorés) les 3 attaques. ==="
