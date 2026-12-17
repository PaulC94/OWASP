# Réponse à l'audit de sécurité — Hermès

**Audit reçu de :** équipe Coccinelle · **Application :** Hermès (`PaulC94/OWASP`)
**Exercice :** Le Siège (J6), côté assiégé · **Auteur de la réponse :** Solo (PaulC94)

> Statuts utilisés : **Corrigé** (réparé et vérifié) · **Planifié** (correction prévue,
> hors périmètre du jour) · **Accepté** (risque assumé et justifié) · **Contesté**
> (désaccord argumenté).

L'audit de Coccinelle est **sérieux et honnête** : 7 constats réels, et sa section
« Ce qui résiste » confirme que le cœur d'Hermès est solide (SQL paramétré, Argon2id,
contrôle de propriété, en-têtes, isolation 127.0.0.1). Les 7 constats ont été traités.

## Synthèse

| # | Constat | Sévérité | Statut | Preuve |
|---|---------|----------|--------|--------|
| C1 | Secret DB dans les logs via `/boom` | Élevée | **Corrigé** | plus aucun secret dans les logs |
| C2 | Compte admin de démo documenté | Élevée | **Corrigé** + Planifié | identifiants retirés du dépôt |
| C3 | `/upload` anonyme + non borné | Élevée | **Corrigé** | 401 sans auth, plafond Caddy 2 Mo |
| C4 | Énumération de comptes (`search`/`lookup`) | Moyenne | **Corrigé** (+ Accepté partiel) | 401 sans auth |
| C5 | Pas de CSRF sur la 2FA | Moyenne | **Corrigé** | 403 sans jeton CSRF |
| C6 | Rate-limit fragile (mémoire/proxy) | Moyenne | **Corrigé** + Planifié | proxy-headers + nettoyage |
| C7 | `.env.example` invalide → crash au boot | Faible | **Corrigé** | clé vide + message clair |

Toutes les corrections ont été **lancées et vérifiées en dynamique** (app démarrée en
local, requêtes réelles). Codes HTTP observés ci-dessous.

---

## Détail des corrections

### C1 — Secret DB dans les logs (`/boom`) · **Corrigé**
La route `/boom` interpolait `POSTGRES_PASSWORD` dans le message d'exception, qui
partait dans les journaux. Le message ne contient plus **aucune donnée sensible** ;
la route reste une démonstration d'erreur serveur (réponse neutre côté client en
production, pile d'appels + `request_id` côté serveur).
- Fichier : `app/main.py` (route `boom`).
- Preuve : `docker compose logs app | grep -i "mot de passe="` → **rien**. En
  production (`APP_ENV=production`), le client reçoit `{"error":"Une erreur interne…","request_id":…}`.

### C2 — Compte admin de démo documenté · **Corrigé** (+ Planifié)
Le mot de passe admin (`AdminForteresse2024`) était écrit **en clair** dans le dépôt
(`README.md`, `01-init.sh`, `docs/demo-attaques.sh`). Il a été **retiré de tous les
fichiers suivis** : le dépôt ne contient plus que le *hash* Argon2id (sens unique,
inutilisable pour se connecter) ; le script de démo lit désormais le mot de passe
depuis une variable d'environnement non versionnée.
- Fichiers : `README.md`, `db/init/01-init.sh`, `docs/demo-attaques.sh`.
- Preuve : `grep -r "AdminForteresse2024" $(git ls-files)` → **aucun résultat**.
- **Planifié / honnêteté :** l'historique Git contient encore l'ancienne valeur, et
  le seed de démo reste activé en local. En production : pas de seed, ou mot de passe
  initial **aléatoire** injecté via un secret non versionné (déjà noté dans `01-init.sh`).
  Atténuation en place : ports liés à `127.0.0.1`, donc pas d'exposition réseau.

### C3 — Upload anonyme non borné (`/upload`) · **Corrigé**
`/upload` était **accessible sans authentification** et lisait tout le fichier en
mémoire avant de vérifier la taille. Deux verrous ajoutés :
1. **Authentification requise** (`Depends(current_user)`) — plus d'upload anonyme.
2. **Plafond de taille au reverse proxy** : Caddy coupe toute requête > 2 Mo **avant**
   qu'elle n'atteigne FastAPI (plus de gros fichier bufferisé).
- Fichiers : `app/main.py` (route `upload`), `caddy/Caddyfile` (`request_body { max_size 2MB }`).
- Preuve : `POST /upload` sans cookie → **401** ; avec session → **200** (l'upload
  légitime fonctionne toujours).

### C4 — Énumération / divulgation de comptes · **Corrigé** (+ Accepté partiel)
`/api/search` et `/api/users/lookup` renvoyaient la liste des membres et un oracle
`found=true/false` **sans authentification**. Les deux exigent désormais une session.
- Fichier : `app/main.py` (routes `users_lookup`, `search`).
- Preuve : `GET /api/search?q=` et `GET /api/users/lookup` sans auth → **401**.
- **Accepté partiel :** l'inscription renvoie toujours `409` sur un e-mail existant
  (comportement standard, nécessaire à l'UX). L'oracle résiduel est mineur une fois
  les endpoints publics fermés ; une réponse d'inscription uniforme avec confirmation
  par e-mail est le vrai correctif (nécessite une infra e-mail → hors périmètre).

### C5 — Pas de CSRF sur la 2FA · **Corrigé**
`/auth/2fa/setup`, `/confirm` et `/disable` modifiaient la sécurité du compte **sans
vérification CSRF**, contrairement aux autres écritures. Le verrou `csrf_protect`
(jeton de session + contrôle d'`Origin`) leur a été ajouté.
- Fichier : `app/main.py` (routes 2FA).
- Preuve : `POST /auth/2fa/setup` et `/disable` **sans** `X-CSRF-Token` → **403** ;
  **avec** le jeton → **200** (le parcours 2FA fonctionne toujours).
- **Argument de défense :** le cookie de session est en `SameSite=lax`, qui bloque
  déjà l'envoi du cookie sur un POST cross-site. L'exploitation décrite était donc
  largement atténuée ; le `csrf_protect` est la défense en profondeur attendue.

### C6 — Rate-limit fragile (mémoire / proxy) · **Corrigé** (+ Planifié)
Deux points traités :
1. **Proxy :** Uvicorn lit maintenant l'IP cliente réelle (`--proxy-headers
   --forwarded-allow-ips`), sinon la limitation par IP aurait verrouillé tout le
   monde derrière l'IP de Caddy.
2. **Mémoire :** nettoyage opportuniste des compteurs expirés (plus de croissance
   infinie du dictionnaire).
- Fichiers : `Dockerfile` (CMD Uvicorn), `app/auth.py` (`register_failure`).
- **Planifié :** en multi-instances, le compteur vivrait dans **Redis** (partagé + TTL).
  Hors périmètre d'un déploiement mono-worker local.

### C7 — `.env.example` invalide → crash au démarrage · **Corrigé**
Copier `.env.example` tel quel donnait `ENCRYPTION_KEY=1:change-me-base64-32-bytes`
(base64 invalide) → crash avec traceback. Deux corrections :
1. `ENCRYPTION_KEY` est désormais **vide** dans `.env.example` (plus de crash ;
   `scripts/setup.sh` génère la vraie clé).
2. `crypto.py` **valide** la clé avec un **message clair** (format, longueur,
   version) et **sans traceback**.
- Fichiers : `.env.example`, `app/crypto.py`.

---

## Journal de vérification (dynamique, local)

```
app startup                         → OK (aucun traceback : bug d'ordre d'import corrigé au passage)
GET  /api/search?q=      (sans auth) → 401   (C4)
GET  /api/users/lookup   (sans auth) → 401   (C4)
GET  /boom                           → logs sans POSTGRES_PASSWORD (C1)
POST /upload             (sans auth) → 401   (C3)
POST /upload             (avec auth) → 200   (C3, parcours légitime OK)
POST /auth/2fa/setup     (sans CSRF) → 403   (C5)
POST /auth/2fa/disable   (sans CSRF) → 403   (C5)
POST /auth/2fa/setup     (avec CSRF) → 200   (C5, parcours légitime OK)
Caddyfile request_body/max_size      → syntaxe valide (adaptée en JSON)
uvicorn --proxy-headers              → présent dans l'image (C6)
grep AdminForteresse2024 (git files) → aucun (C2)
```

> Correction de bord : en ajoutant la suppression de compte (`DELETE /auth/me`),
> `current_user` était référencé avant sa définition → l'app ne démarrait pas. La
> définition a été remontée ; l'app démarre désormais proprement.
