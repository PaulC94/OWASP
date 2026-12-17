# Changelog — Hermès (projet La Forteresse)

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/).

## [1.1.0] — 2026-12-17 — Rempart « Les Tours de Guet »
Automatisation de la sécurité : « la sécurité se vérifie seule à chaque push,
et toute attaque laisse une trace ».

### Ajouté
- **Pipeline CI de sécurité** (`.github/workflows/securite.yml`) exécuté à chaque
  push/PR : SAST (Semgrep + Bandit), scan de dépendances (pip-audit), tests
  d'attaque (pytest), DAST (OWASP ZAP baseline). Chaque étape publie un rapport.
- **Règles Semgrep maison** (`.semgrep.yml`) : barrière bloquante sur les invariants
  de sécurité (CORS, cookie durci, SQL paramétré, hachage fort, pas d'injection de
  commande, pas de `debug=True`).
- **Journal de sécurité / d'attaque** (`app/security_log.py`) : une ligne JSON par
  événement (connexion, 2FA, verrouillage, 401/403, CSRF, upload refusé, 500, admin),
  e-mail pseudonymisé. Les signaux hostiles sont marqués `attack: true`.
- **Scan de dépendances** : `requirements.lock.txt` (versions épinglées), pip-audit
  dans le CI, et `.github/dependabot.yml` (PR de mise à jour automatiques).
- **Auto-audit local** (`scripts/auto-audit.sh`) : rejoue SAST + deps + tests avant push.
- **Tri ZAP** (`.zap/rules.tsv`) + `docs/rapport-zap.md`.
- Doc de correspondance quêtes → artefacts (`docs/tours-de-guet.md`).

### Durci
- **Fail-closed** : en production, l'app refuse de démarrer sans `ENCRYPTION_KEY`
  (plutôt indisponible que dégradée). La 500 reste neutre (message + `request_id`).

## [1.0.0] — Livrable initial
- API FastAPI sécurisée : Argon2id, sessions serveur, 2FA TOTP, anti-CSRF
  (synchronizer token), CORS strict, en-têtes de sécurité + CSP, HTTPS via Caddy,
  PostgreSQL au moindre privilège, chiffrement AES-256-GCM du champ sensible,
  suppression de compte (RGPD), limitation anti-force-brute.
- Front React (Vite), servi en même origine que l'API.
- Réponse à l'audit Coccinelle (7 constats) — cf. `docs/reponse-audit-coccinelle.md`.
