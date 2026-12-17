#!/usr/bin/env bash
# Auto-audit — rempart « Les Tours de Guet ».
# Rejoue EN LOCAL le même contrôle de sécurité que le pipeline CI, avant de
# pousser : SAST (Semgrep + Bandit), scan des dépendances (pip-audit), tests
# d'attaque (pytest). But : « se vérifier soi-même » et ne rien envoyer de cassé.
#
# Usage :  ./scripts/auto-audit.sh
# Les outils sont installés dans un venv jetable (.venv-audit, hors git).
# Les rapports sont écrits dans reports/ (hors git).
set -u
cd "$(dirname "$0")/.."

VENV=.venv-audit
REPORTS=reports
mkdir -p "$REPORTS"

echo "==> Préparation de l'environnement d'audit ($VENV)"
python3 -m venv "$VENV" >/dev/null 2>&1 || true
# shellcheck disable=SC1091
source "$VENV/bin/activate"
pip install --quiet --upgrade pip >/dev/null
pip install --quiet semgrep bandit pip-audit >/dev/null

fail=0
run() {   # run <nom> <fichier-rapport> <commande...>
  local name="$1"; shift
  local out="$1"; shift
  echo
  echo "==> $name"
  if "$@" >"$REPORTS/$out" 2>&1; then
    echo "    OK  → reports/$out"
  else
    echo "    ⚠ constats → reports/$out (à examiner)"
    fail=1
  fi
}

# SAST : barrière des règles maison (doit passer), puis rapport complet (informatif).
run "SAST · Semgrep (règles maison, barrière)" semgrep-maison.txt \
    semgrep scan --config .semgrep.yml --error --metrics=off app/
run "SAST · Semgrep (référentiels OWASP, informatif)" semgrep-complet.txt \
    semgrep scan --config .semgrep.yml --config p/python --config p/security-audit \
    --config p/owasp-top-ten --metrics=off app/
run "SAST · Bandit" bandit.txt \
    bandit -r app/ -ll
run "Dépendances · pip-audit" pip-audit.txt \
    pip-audit -r requirement.txt --desc

# Tests d'attaque (si les deps applicatives sont installables).
echo
echo "==> Tests d'attaque · pytest (optionnel en local)"
if pip install --quiet -r requirement.txt -r requirements-dev.txt >/dev/null 2>&1; then
  if APP_ENV=development pytest -q >"$REPORTS/pytest.txt" 2>&1; then
    echo "    OK  → reports/pytest.txt"
  else
    echo "    ⚠ échecs → reports/pytest.txt"
    fail=1
  fi
else
  echo "    (sauté : dépendances applicatives non installées localement)"
fi

deactivate 2>/dev/null || true
echo
if [ "$fail" -eq 0 ]; then
  echo "==> Auto-audit : RAS. Rapports dans reports/."
else
  echo "==> Auto-audit : des points sont à examiner (voir reports/). Barrière SAST maison = bloquante."
fi
exit "$fail"
