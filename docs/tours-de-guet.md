# Rempart 5 — Les Tours de Guet 🗼

> « La sécurité se vérifie seule à chaque push, et toute attaque laisse une trace. »

Ce document relie **chaque quête** du rempart à **l'artefact réel** dans le dépôt,
et prépare la question « tu dois savoir répondre à ça ». Rien n'est décoratif :
chaque brique tourne.

## Vue d'ensemble

| # | Quête | Artefact(s) | Type |
|---|-------|-------------|------|
| 1 | Le rapport ZAP trié | `.zap/rules.tsv`, job `dast-zap`, `docs/rapport-zap.md` | DAST |
| 2 | Semgrep sur un extrait | `.semgrep.yml`, `reports/semgrep-*.txt` | SAST |
| 3 | Le journal d'attaque | `app/security_log.py` (`attack=True`) | Runtime |
| 4 | Le pipeline de sécurité | `.github/workflows/securite.yml` | CI |
| 5 | Des dépendances saines | `.github/dependabot.yml`, `requirements.lock.txt`, pip-audit | Deps |
| 6 | ZAP sur votre app | job `dast-zap` (ZAP baseline sur l'app en marche) | DAST |
| 7 | Le journal de sécurité | `app/security_log.py` (`logs/security.log`) | Runtime |
| 8 | Fermé en cas de panne | fail-closed au démarrage + handler 500 neutre | Code |
| 9 | L'auto-audit | `scripts/auto-audit.sh` | Outil |
| 10 | La forteresse livrée | `README.md`, `docker-compose.yaml`, `CHANGELOG.md`, `requirements.lock.txt` | Livraison |
| 11 | La tour automatique | `.github/workflows/securite.yml` (push → tout tourne seul) | CI |

## Détail par quête

### 1 & 6 — ZAP (rapport trié / ZAP sur votre app)
- Le job **`dast-zap`** lance la stack (`db` + `app` sur `127.0.0.1:8000`, sans Caddy
  en CI) puis **OWASP ZAP baseline** contre l'app en marche.
- **Le tri** vit dans **`.zap/rules.tsv`** : chaque alerte est classée `FAIL` / `WARN`
  / `IGNORE` **avec justification** (ex. HSTS absent en CI car posé par Caddy ;
  CSP et `nosniff` en `FAIL` car ils ne doivent jamais disparaître).
- Rapport lisible : `docs/rapport-zap.md` (synthèse) + l'artifact du job.
- **Réponse à l'oral :** « La plupart des alertes baseline sont des en-têtes ; je les
  ai triées : celles qu'on couvre déjà (CSP, nosniff) sont en FAIL pour détecter une
  régression, HSTS est IGNORE en CI car il vient de Caddy, le reste est WARN informatif.
  Aucune alerte haute n'est réelle. »

### 2 — Semgrep sur un extrait
- **`.semgrep.yml`** = 6 règles **maison** qui encodent nos invariants : pas de CORS
  `*`, cookie de session durci, pas de SQL par f-string, pas de md5/sha1 pour un mot
  de passe, pas d'`os.system`/`shell=True`, pas de `debug=True` codé en dur.
- Ces règles sont la **barrière** du CI (`semgrep --error`) : une régression casse le push.
- Rapport réel : `reports/semgrep-maison.txt` et `reports/semgrep-complet.txt`.
- **Réponse à l'oral :** montrer une règle (ex. `hermes-sql-fstring`), expliquer le
  motif détecté et pourquoi c'est dangereux, puis montrer qu'on utilise des requêtes
  paramétrées (donc la règle est verte).

### 3 & 7 — Journal d'attaque / de sécurité
- **`app/security_log.py`** : journal DÉDIÉ (logger `hermes.security` + fichier
  `logs/security.log` en append, rotation). Une ligne **JSON** par événement.
- Événements branchés dans `app/main.py` : connexion réussie/échouée, 2FA échouée,
  **verrouillage anti-force-brute**, **401** (accès sans session), **403** (élévation
  de privilège), **rejet CSRF**, **upload refusé**, **erreur 500**, accès admin,
  suppression de compte.
- Le **journal d'attaque** = le sous-ensemble marqué `"attack": true` (signaux
  hostiles) ; le **journal de sécurité** = l'ensemble (attaques + actions sensibles).
- RGPD : l'e-mail est **pseudonymisé** (haché tronqué), jamais de mot de passe.
- **Réponse à l'oral :** « Je tente 6 connexions ratées → on voit `login_failure` ×5
  puis `account_locked`, avec l'IP et l'e-mail haché. La trace existe, sans donnée en clair. »

### 4 & 11 — Pipeline de sécurité / La tour automatique
- **`.github/workflows/securite.yml`** s'exécute **à chaque push et PR** (`on: push`),
  sans intervention : SAST (Semgrep + Bandit), scan de dépendances (pip-audit), tests
  d'attaque (pytest), DAST (ZAP). Chaque étape produit un **artifact**.
- C'est « la tour automatique » : la vérification se fait seule.
- **Réponse à l'oral :** dérouler les jobs, montrer qu'une règle Semgrep maison en
  échec (ou un test d'attaque qui casse) fait **échouer le push**.

### 5 — Des dépendances saines
- **`requirements.lock.txt`** : versions **épinglées** (sorties réelles de `pip freeze`),
  pour un build **reproductible**.
- **pip-audit** (job `dependances-saines` + auto-audit) : alerte sur les CVE connues.
- **`.github/dependabot.yml`** : PR automatiques de mise à jour (pip + actions + docker).
- **Réponse à l'oral :** « Les versions sont figées, pip-audit vérifie les CVE à chaque
  push, et Dependabot ouvre une PR quand une version plus sûre sort. »

### 8 — Fermé en cas de panne (fail-closed)
- **Au démarrage** : en production, l'app **refuse de booter** sans `ENCRYPTION_KEY`
  (cf. `app/main.py`) — plutôt indisponible que dégradée/ouverte.
- **À l'exécution** : le handler d'exception renvoie une **500 neutre** (message
  générique + `request_id`), jamais la trace. Une erreur = on refuse proprement.
- **Réponse à l'oral :** « En cas de panne, on ferme : pas de clé → pas de démarrage ;
  exception imprévue → réponse neutre, détail seulement dans les logs serveur. »

### 9 — L'auto-audit
- **`scripts/auto-audit.sh`** rejoue EN LOCAL le même contrôle que le CI (Semgrep,
  Bandit, pip-audit, pytest) dans un venv jetable, et écrit `reports/`.
- **Réponse à l'oral :** « Avant de pousser, je lance `./scripts/auto-audit.sh` ;
  si la barrière SAST maison casse, je corrige avant le push. »

### 10 — La forteresse livrée
- Livraison **reproductible** : `docker-compose.yaml` (un `up` lance tout),
  `requirements.lock.txt` (versions figées), `README.md` (lancement + comptes de test),
  `CHANGELOG.md` (versions). Image `v1.0`.
- **Réponse à l'oral :** « `docker compose up` suffit ; versions figées, procédure dans
  le README, changements tracés dans le CHANGELOG. »

## Lancer soi-même
```bash
# Auto-audit complet (SAST + deps + tests)
./scripts/auto-audit.sh

# Voir le journal d'attaque en direct (après quelques tentatives ratées)
docker compose logs -f app | grep '"attack": true'
```
