# Hermès

![Sécurité (Tours de Guet)](https://github.com/PaulC94/OWASP/actions/workflows/securite.yml/badge.svg)

Plateforme d'agents IA — API sécurisée. Projet du module Sécurité des applications (La Forteresse).

> **Sécurité en continu** : à chaque push, le pipeline CI rejoue SAST (Semgrep + Bandit),
> scan de dépendances (pip-audit), tests d'attaque et DAST (OWASP ZAP). Détail et
> correspondance avec les quêtes « Tours de Guet » : [`docs/tours-de-guet.md`](docs/tours-de-guet.md).
> Avant de pousser, `./scripts/auto-audit.sh` rejoue le tout en local.

## Lancer l'app

**Prérequis** : Docker (Docker Desktop ou OrbStack) ; pour le HTTPS, [mkcert](https://github.com/FiloSottile/mkcert).

**1. Préparer secrets + certificats** (une seule fois). Le script crée `.env` (avec une
`ENCRYPTION_KEY` et des mots de passe **générés**) et les certificats HTTPS locaux :

- **Windows (PowerShell)** : `./scripts/setup.ps1`
- **macOS / Linux** : `./scripts/setup.sh`

**2. Lancer :**

```bash
docker compose up --build       # app + caddy + db
```

Puis ouvrir **https://localhost** (comptes de démo ci-dessous). Première fois, pour le
cadenas vert : relancer le navigateur après le script (il a installé la CA mkcert).

**Sans mkcert (ex. machine d'audit) — mode HTTP simple**, sans Caddy ni certificats :

- **Windows (PowerShell)** : `$env:APP_ENV="development"; docker compose up --build app db`
- **macOS / Linux** : `APP_ENV=development docker compose up --build app db`

Puis ouvrir **http://localhost:8000**.

**Comptes de démo** (locaux, seedés au 1er démarrage — valables uniquement en local) :

| Compte | E-mail | Rôle |
|---|---|---|
| Alice | `alice@hermes.local` | admin |
| Bob | `bob@hermes.local` | user |

Les mots de passe de ces comptes ne sont **pas versionnés** : le dépôt n'en stocke
que le *hash* Argon2id (sens unique, inutilisable pour se connecter). Pour explorer
l'application, créez votre propre compte via l'onglet **Créer un compte**.

## Les 8 briques

| # | Brique | Où, dans l'app |
|---|---|---|
| 01 | Comptes (inscription / connexion / déconnexion) | onglet Connexion, `/auth/*` |
| 02 | Deux rôles + page admin réservée | onglet **Administration** (admin seul), `/admin/users` |
| 03 | Ressource à soi (CRUD complet, dont **suppression**) | onglet **Mes notes**, `/notes` (POST/GET/PUT/DELETE) |
| 04 | **Texte partagé**, lu par les autres | onglet **Mur partagé**, `/messages` |
| 05 | Recherche (filtre base) | onglet **Recherche**, `/api/search` |
| 06 | Upload (pièce jointe vérifiée au contenu) | onglet **Profil**, `/upload` |
| 07 | API JSON (≥ 2 routes) | toute l'API (voir Swagger) |
| 08 | **Champ sensible chiffré** (AES-256-GCM) | onglet **Profil** → Téléphone, `/auth/profile` |

Le **champ sensible** (téléphone) est **chiffré au repos en AES-256-GCM** ([`app/crypto.py`](app/crypto.py)) :
clé **hors du code** (`ENCRYPTION_KEY`), **IV neuf** à chaque chiffrement, intégrité GCM, **version de clé**
pour la rotation. La base ne contient que le chiffré ; seul le propriétaire le relit déchiffré.

## API & Swagger

- **Doc interactive** : **https://localhost/docs** (Swagger-UI hébergé en local, aucun CDN → conforme à la CSP stricte).
- **Schéma OpenAPI** : `/openapi.json`.
- Chaque route documente ses **codes de réponse** et sa **sécurité** (`cookieAuth` 🔒) : l'API se teste sans ouvrir le code.

## Frontend React

Application **React (Vite)**, code source dans [`frontend/`](frontend/), build dans `app/static/`,
**servi en même origine** que l'API (cookies, CSP et CORS stricts s'appliquent, scripts en `'self'`).

```bash
cd frontend && npm install && npm run build   # régénère app/static après une modif du front
```

## Variables d'environnement

| Variable | Rôle |
|---|---|
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | accès à la base |
| `ENCRYPTION_KEY` | clé du chiffrement AES-256-GCM (format `version:base64-32-octets`) |

Le fichier `.env` n'est **jamais** versionné (voir [`.gitignore`](.gitignore)) ; voir [`.env.example`](.env.example).

## Sécurité

Défenses en place (détail complet dans **[docs/securite.md](docs/securite.md)**) :

- Mots de passe hachés **Argon2id** · connexion **freinée** (rate-limit) · **2FA TOTP**
- Cookie de session **durci** (`HttpOnly` · `Secure` · `SameSite`) · **anti-CSRF** (jeton + Origin)
- **Rôles vérifiés côté serveur** · **contrôle de propriété** des notes (IDOR → 404)
- Requêtes SQL **paramétrées** · sortie **échappée** · **upload** vérifié au contenu · erreurs **génériques**
- **HTTPS** (Caddy + mkcert) · **CORS** liste blanche · **CSP** + en-têtes de sécurité · dépôt **sans secret** (gitleaks)

## Utilisation de l'IA

- **Outil** : Claude (assistant de code), utilisé tout au long du projet.
- **Fait avec l'IA** : squelette Docker + FastAPI, puis rempart par rempart les défenses, les tests d'attaque,
  le frontend de démo et la documentation Swagger.
- **Vérifié nous-mêmes** : relu et compris chaque défense (le *pourquoi*), testé chaque route à la main
  (codes 400/401/403/404/429, erreurs sans SQL ni trace), rejoué les attaques en labo (Juice Shop, DVWA).
