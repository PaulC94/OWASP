# Hermes

Plateforme d'agents IA. Projet du module Sécurité des applications (La Forteresse).

## Lancer le projet
```bash
cp .env.example .env     # puis mettre un vrai mot de passe
docker compose up --build
```
- Page de garde : http://localhost:8000
- Santé : http://localhost:8000/health

## Variables d'environnement
| Variable | Rôle |
|---|---|
| POSTGRES_USER | utilisateur de la base |
| POSTGRES_PASSWORD | mot de passe de la base |
| POSTGRES_DB | nom de la base |

Le fichier `.env` n'est **jamais** versionné (voir `.gitignore`).

## Utilisation de l'IA
- **Outil** : Claude (assistant de code), utilisé tout au long du projet.
- **Ce qui a été fait avec l'IA** : le squelette Docker + FastAPI au départ, puis,
  rempart par rempart, l'implémentation des défenses (requêtes paramétrées, sortie
  échappée, upload verrouillé, erreurs génériques, hachage Argon2id, connexion
  freinée, cookie durci, 2FA TOTP, rôles côté serveur, contrôle de propriété,
  anti-CSRF, HTTPS/Caddy, CORS, en-têtes de sécurité), les tests d'attaque, le front
  de démo et la documentation Swagger.
- **Ce qu'on a vérifié / fait nous-mêmes** : relu chaque défense et compris le
  *pourquoi* (pas seulement le *comment*) ; testé chaque route à la main (bons codes
  400/401/403/404/429, messages d'erreur sans SQL ni trace) ; rejoué les attaques en
  labo (Juice Shop, DVWA) pour confirmer que la parade tient ; déposé chaque preuve
  dans la Forteresse. *(À ajuster avec les mots de ton groupe.)*
## Sécurité

### Carte des menaces (Rempart 1)

> Hermes est aujourd'hui un squelette (page d'accueil, `/health`, Postgres). La carte couvre l'existant **et** les fonctions prévues d'une plateforme d'agents IA (comptes, agents, conversations, outils, appels à un fournisseur de LLM). Les éléments prévus sont marqués *(prévu)*.

#### 1. Ce qu'on protège
| Bien | Où il vit |
|---|---|
| Comptes utilisateurs (identifiants, sessions) *(prévu)* | Postgres, cookie / jeton côté navigateur |
| Conversations et données envoyées aux agents (souvent personnelles) *(prévu)* | Postgres |
| Secrets : mot de passe Postgres, clé API du fournisseur LLM | `.env`, variables d'environnement des conteneurs |
| Actions réservées à l'admin (gestion des utilisateurs et des agents) *(prévu)* | API FastAPI |
| Budget LLM et disponibilité du service | compte du fournisseur LLM, conteneur `app` |

#### 2. Flux et frontières de confiance
```
 ZONE NON FIABLE        │ ZONE APP (conteneur app)        │ ZONE DONNÉES (conteneur db)
                        │                                  │
 [Navigateur] ──HTTP──▶ │ [FastAPI / uvicorn :8000] ──────▶│ [Postgres 16, volume pgdata]
   (F1)                 │   /  /health  /docs              │   (F2) réseau docker interne
                        │   /api/... (prévu)               │
                        │        │                         │
                        │        ├──HTTPS──▶ [API LLM externe]        (F3, prévu)
                        │        └─────────▶ [outils des agents : web, fichiers] (F4, prévu)
                        │                                  │
 [Dépendances pip, image python:3.12-slim, postgres:16] chargées dans les conteneurs (F5)
```
- **F1** navigateur → app : tout ce qui arrive est contrôlé par l'attaquant. Le port est lié à `127.0.0.1`, donc pas exposé au réseau local.
- **F2** app → base : une entrée utilisateur mise dans une requête SQL franchit cette frontière.
- **F3** app ↔ LLM : on envoie des données au fournisseur, et **ce que le modèle renvoie n'est pas fiable**.
- **F4** agent → outils : l'agent agit au nom de l'utilisateur, potentiellement piloté par un texte malveillant.
- **F5** code tiers : paquets et images exécutés avec les droits des conteneurs.

#### Capture Burp

![Burp › Target › Site map](docs/capture-burp-site-map.webp)

*Cartographie des surfaces d'entrée avec Burp (Proxy + Target › Site map), réalisée sur OWASP Juice Shop.*

#### 3. Surfaces d'entrée
| Type | Aujourd'hui | Prévu |
|---|---|---|
| Formulaires | aucun | inscription, connexion, création d'agent, saisie des messages (prompts) |
| URL | `GET /`, `GET /health`, `/docs` et `/openapi.json` (exposés par défaut par FastAPI) | `/api/agents/{id}`, `/api/conversations/{id}`… |
| Cookies | aucun | cookie de session ou jeton JWT |
| Fichiers | aucun | documents joints aux agents (PDF, texte) |
| API | — | API JSON, réponses du LLM, résultats des outils (pages web lues par l'agent) |
| Dépendances | `requirement.txt` **sans versions figées** (fastapi, uvicorn, psycopg), images Docker | SDK du fournisseur LLM |

#### 4. Cinq menaces classées (impact × probabilité)
| # | Menace (STRIDE) | Entrée | Impact | Proba | Parade |
|---|---|---|---|---|---|
| **1** | **Injection de prompt → élévation de privilèges** : un texte malveillant (message, document joint, page web lue par l'agent) détourne l'agent pour appeler des outils, lire les données d'un autre utilisateur ou exfiltrer des secrets | prompts, fichiers, résultats d'outils (F1, F3, F4) | Critique | Élevée | traiter la sortie du LLM comme non fiable ; outils en liste blanche avec les **droits de l'utilisateur** (jamais ceux de l'app) ; confirmation humaine pour les actions sensibles ; aucun secret dans le contexte du modèle |
| **2** | **Contrôle d'accès cassé (IDOR)** : lire ou modifier l'agent ou la conversation d'un autre en changeant `{id}` dans l'URL | URL et API (F1) | Élevé | Élevée | vérifier côté serveur, à chaque requête, que la ressource appartient à l'utilisateur ; identifiants non devinables (UUID) en plus, jamais à la place |
| **3** | **Fuite de secrets** : clé LLM ou mot de passe Postgres commité, affiché dans une erreur ou dans `/docs` | `.env`, erreurs, dépôt Git (F5) | Élevé | Moyenne | `.env` déjà ignoré ✔ ; erreurs génériques ✔ (`/health`) ; ajouter le `.env.example` manquant sans valeurs réelles ; désactiver `/docs` en production ; scanner les secrets (gitleaks) |
| **4** | **Usurpation de compte** : force brute, vol de session | formulaire de connexion, cookie (F1) | Élevé | Moyenne | mots de passe hachés (argon2/bcrypt), limitation des tentatives, cookie `HttpOnly; Secure; SameSite` |
| **5** | **Déni de service / déni de portefeuille** : boucles d'agent ou prompts énormes qui vident le budget LLM et saturent le serveur | prompts, API (F1, F3) | Moyen | Élevée | quotas par utilisateur, taille maximale des prompts, nombre maximal d'étapes par agent, délai d'expiration, plafond de dépenses chez le fournisseur |

À surveiller aussi :
- **Injection SQL** dès qu'on écrira des requêtes : rester sur des requêtes paramétrées psycopg (`%s`), jamais de f-string.
- **XSS** si on affiche la sortie du LLM en HTML : l'échapper.
- **Dépendances** : figer les versions dans `requirement.txt`, lancer `pip-audit`.
- **Conteneur** : l'app tourne en root ; ajouter un utilisateur non privilégié (`USER`) dans le Dockerfile.
- **Répudiation** : journaliser les actions des agents (qui, quoi, quel outil).

#### 5. La menace la plus grave
**L'injection de prompt.** Elle entre par tout texte que l'agent lit : le message de l'utilisateur, mais aussi un document joint ou une page web récupérée par un outil. Le modèle ne fait pas la différence entre données et instructions, donc un texte piégé peut lui faire exécuter des outils avec les droits de l'app. La parade principale : ne jamais faire confiance à la sortie du modèle et limiter ce que l'agent peut faire, en lui donnant les droits de l'utilisateur et une confirmation pour les actions sensibles.

### Rempart — Requêtes paramétrées (défense)

Toutes les requêtes SQL de Hermes passent par des **paramètres** : le texte SQL
est fixe, la donnée de l'utilisateur est envoyée à part. Elle ne touche jamais
la requête.

Extrait de [`app/db.py`](app/db.py) :

```python
def find_user_by_email(email: str):
    cur.execute(
        "SELECT id, email, display_name FROM users WHERE email = %s",
        (email,),   # <-- la donnée, séparée de la requête
    )
```

**Où la donnée est-elle séparée de la requête ?** Le `%s` n'est pas un
formatage de chaîne Python : c'est un *placeholder* psycopg. La requête
(`"... WHERE email = %s"`) et la donnée (le tuple `(email,)`) sont passées en
**deux arguments distincts** à `execute()`. psycopg envoie la requête et la
valeur séparément à PostgreSQL, qui traite la valeur comme une donnée, jamais
comme du code. (À l'inverse, une f-string `f"... email = '{email}'"` collerait
la donnée dans le texte : c'est ça qu'on n'utilise jamais.)

**Preuve (injection sans effet) :**

| Requête | Résultat |
|---|---|
| `email=alice@hermes.local` | `{"found": true, "user": {...Alice}}` |
| `email=' OR '1'='1` | `{"found": false, "user": null}` |
| `q=%' OR '1'='1` (recherche, bonus) | `{"results": []}` |

Le `' OR '1'='1` est cherché **tel quel** comme e-mail : aucune ligne ne
correspond, rien d'anormal.

**Compte au moindre privilège :** l'app ne se connecte pas en administrateur.
Un rôle applicatif `hermes_app` est créé `NOSUPERUSER NOCREATEDB NOCREATEROLE`,
avec uniquement `SELECT, INSERT` sur la table `users` (voir
[`db/init/01-init.sh`](db/init/01-init.sh)). Le compte admin ne sert qu'à créer
le schéma. Même en cas de faille, l'app ne peut ni supprimer de table ni créer
de compte.

### Rempart — Sortie échappée (défense)

Toute donnée saisie par un utilisateur et affichée est **échappée** selon son
contexte : elle sort en **texte**, jamais interprétée comme du HTML.

**Où une donnée utilisateur est affichée :** l'endpoint `/greet` rend le
paramètre `name` via le template [`app/templates/greet.html`](app/templates/greet.html) :

```html
<h1>Bonjour, {{ name }} 👋</h1>
```

`{{ name }}` est **auto-échappé par Jinja2** : `<` devient `&lt;`, `>` devient
`&gt;`. La donnée sort donc en texte, pas en HTML. (Sans template : `html.escape()`
côté serveur, ou `element.textContent` côté JavaScript.)

**Preuve :** `GET /greet?name=<img src=x onerror=alert(1)>` renvoie un HTML où le
payload est échappé (`&lt;img src=x onerror=alert(1)&gt;`). Le navigateur
l'affiche **en toutes lettres** : aucune balise `<img>` n'est créée, aucun
`onerror`, aucun script. Capture : [`docs/preuve-sortie-echappee.png`](docs/preuve-sortie-echappee.png).

**CSP (bonus) :** un middleware ajoute à chaque réponse une Content-Security-Policy
simple (voir [`app/main.py`](app/main.py)) :

```
Content-Security-Policy: default-src 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
```

Même si un script hostile passait, `default-src 'self'` l'empêcherait de
s'exécuter.

### Rempart — Upload verrouillé (défense)

L'endpoint `POST /upload` ([`app/storage.py`](app/storage.py)) n'accepte que ce
qu'il attend et vérifie le **contenu**, pas l'extension :

- **Liste blanche** : `image/jpeg` et `image/png` uniquement.
- **Contenu vérifié** par signature (*magic bytes* : `FF D8 FF` pour un JPEG,
  `89 50 4E 47` pour un PNG) — le nom et l'extension sont ignorés.
- **Renommage** : nom aléatoire + extension imposée par le type détecté.
- **Taille max** : 2 Mo.
- **Stockage hors dossier public** : `/data/uploads`, qui n'est servi par aucune
  route statique.
- **Service en pièce jointe** : `GET /files/{id}` renvoie
  `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`, donc le
  fichier est téléchargé, jamais exécuté ni affiché.

**Preuve :**

| Fichier envoyé | Réponse |
|---|---|
| un vrai `.png` | `HTTP 200` accepted, renommé `b2b7…369.png` |
| script PHP renommé `script.jpg` | `HTTP 400` « le contenu n'est pas une image JPEG ou PNG » |
| `image.svg` (XML + `<script>`) | `HTTP 400` refusé |

Capture : [`docs/preuve-upload-verrouille.png`](docs/preuve-upload-verrouille.png).

**« Que se passe-t-il si je renomme un script en .jpg et que je l'envoie ? »**
Il est **refusé** : on ne regarde pas le nom mais le contenu réel. Un script PHP
n'a pas la signature d'une image, il n'entre donc pas dans la liste blanche.
Même s'il passait, il serait renommé, stocké hors du dossier public et servi en
pièce jointe avec `nosniff` : le serveur ne l'exécuterait jamais.

### Rempart — Erreurs génériques (défense)

Quand une erreur survient, l'utilisateur voit un **message neutre** ; le détail
(type, message, pile d'appels) reste dans les **journaux du serveur**, et le
**mode debug est coupé** hors développement. Voir [`app/main.py`](app/main.py).

**Ce que voit l'utilisateur** (`GET /boom`, qui déclenche une vraie erreur) :

```json
HTTP 500
{ "error": "Une erreur interne est survenue.", "request_id": "acf428a2cc14" }
```

Aucune trace, aucun type d'exception, aucun secret — seulement un identifiant.

**Où est passé le détail :** un gestionnaire global
(`@app.exception_handler(Exception)`) journalise l'erreur complète côté serveur
via `logger.exception()`, avec le **même `request_id`** :

```
ERROR [acf428a2cc14] erreur non gérée sur GET /boom
Traceback (most recent call last): ...
RuntimeError: connexion DB impossible (mot de passe=***) — DÉTAIL SENSIBLE
```

Le `request_id` relie la réponse de l'utilisateur à la ligne de journal sans
rien révéler.

**Mode debug coupé hors dev :**

```python
APP_ENV = os.environ.get("APP_ENV", "production")  # défaut : production
DEBUG   = APP_ENV == "development"
app     = FastAPI(title="Hermes", debug=DEBUG)      # debug OFF en prod
```

Preuve que le debug est OFF : si le mode debug de Starlette était actif, la
réponse HTTP contiendrait la pile d'appels ; ici l'utilisateur ne reçoit que le
message neutre. Capture : [`docs/preuve-erreurs-generiques.png`](docs/preuve-erreurs-generiques.png).

**« Montre la réponse vue par l'utilisateur quand une erreur survient. Où est
passé le détail ? »** L'utilisateur reçoit `{"error": "...", "request_id": "..."}`
en HTTP 500. Le détail est parti dans les journaux du serveur
(`logger.exception()`), retrouvable par le `request_id`.

### Rempart — Les tests d'attaque (défense, palier or)

Une suite automatisée ([`tests/test_attaques.py`](tests/test_attaques.py)) envoie
les charges d'attaque du jour et vérifie, toute seule, qu'elles **échouent
proprement**. Les trois passent au vert :

```
$ BASE_URL=http://127.0.0.1:8000 pytest -v tests/test_attaques.py
tests/test_attaques.py::test_injection_sql_donne_un_resultat_sain PASSED
tests/test_attaques.py::test_xss_ressort_echappee                 PASSED
tests/test_attaques.py::test_upload_interdit_est_refuse           PASSED
========================= 3 passed in 0.17s =========================
```

Lancer les tests (l'app doit tourner sur `127.0.0.1:8000`) :

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
BASE_URL=http://127.0.0.1:8000 pytest -v tests/test_attaques.py
```

**« Comment sais-tu que l'attaque a échoué, et pas juste "pas planté" ? »**
Chaque test affirme un **résultat sain précis**, pas seulement l'absence
d'erreur, et ajoute un **contrôle positif** (une entrée bénigne qui, elle, doit
réussir) :

- **SQLi** : `email=' OR '1'='1` → `found:false`, `user:null` (pas un dump, pas un
  500). Contrôle positif : `alice@hermes.local` → `found:true`.
- **XSS** : la charge brute `<img ...>` **n'apparaît pas** dans le HTML et on la
  retrouve échappée (`&lt;img ...&gt;`). Contrôle positif : le nom `Alice`
  s'affiche.
- **Upload** : un `.jpg` qui est un script PHP → `HTTP 400`. Contrôle positif :
  un vrai PNG → `HTTP 200`, `accepted:true`.

Un test qui vérifierait seulement « pas d'exception » passerait au vert même si
l'injection renvoyait toute la table. Ici le vert ne peut venir que d'une défense
qui marche : si elle était cassée, soit l'attaque renverrait des données
(assertion rouge), soit le contrôle positif échouerait. Capture :
[`docs/preuve-tests-attaque.png`](docs/preuve-tests-attaque.png).

### Rempart — Le panier d'un autre (offensif, Juice Shop)

Défi **View Basket** résolu sur le Juice Shop local (`localhost:3000`) — une faille
**IDOR** (Insecure Direct Object Reference), catégorie *Broken Access Control*.

**L'attaque :**

```
POST /rest/user/login        -> authentication.bid = 6   (mon panier)
GET  /rest/basket/1          Authorization: Bearer <mon token>
-> { "data": { "id": 1, "UserId": 1, "Products": [ ...3 articles... ] } }
```

Je demande `/rest/basket/1` alors que mon panier est le `6` : le serveur me
renvoie quand même le panier d'un autre utilisateur. Défi marqué résolu dans le
tableau des scores (confirmé par `GET /api/Challenges?name=View Basket` →
`solved:true`). Capture : [`docs/preuve-idor-panier.png`](docs/preuve-idor-panier.png).

**« Qu'est-ce que le serveur aurait dû vérifier avant de renvoyer cette
ressource ? »** Que le panier demandé **appartient** à l'utilisateur authentifié :
comparer le `bid` de l'URL (`1`) au `bid` lié au token (`6`) et renvoyer `403`
sinon. Le serveur a **authentifié** (« qui es-tu ? ») sans **autoriser** (« as-tu
le droit d'accéder à *cette* ressource ? »). Il ne faut jamais faire confiance à
un identifiant d'objet fourni par le client sans contrôle de propriété côté serveur.

### Rempart — La section admin (offensif, Juice Shop)

Défi **Admin Section** résolu sur le Juice Shop local — *Broken Access Control*.
La page d'administration n'est pas dans le menu, mais la route existe : il suffit
de taper l'URL.

**L'attaque :** avec un token de rôle `admin`, naviguer directement vers
`http://localhost:3000/#/administration`. La page se charge (liste des
utilisateurs enregistrés) et le défi passe à `solved:true` (confirmé par
`GET /api/Challenges?name=Admin Section`). Capture :
[`docs/preuve-admin-section.png`](docs/preuve-admin-section.png).

**« Où doit se faire le contrôle d'accès : dans le menu, dans le navigateur, ou
sur le serveur ? »** **Sur le serveur.** Cacher un lien du menu ne protège rien,
et un garde côté navigateur (Angular lisant le rôle dans le token) se contourne en
tapant l'URL ou en modifiant le token côté client. Chaque endpoint d'admin
(`/api/Users`, etc.) doit vérifier lui-même, à chaque requête, que l'appelant a le
rôle admin et renvoyer `401/403` sinon. Le client ne fait que du confort
d'affichage ; l'autorité, c'est le serveur.

### Rempart — Le mot de passe faible (offensif, Juice Shop)

Défi **Password Strength** résolu sur le Juice Shop local — *Broken Authentication*.
Le compte admin utilise un mot de passe faible et classique, et rien ne limite les
tentatives.

**L'attaque :** deviner le mot de passe admin (sans SQLi) :

```
POST /rest/user/login  { "email": "admin@juice-sh.op", "password": "admin123" }
-> 200 OK, connecté en admin.
```

Défi marqué `solved:true` (confirmé par `GET /api/Challenges?name=Password
Strength`). Capture : [`docs/preuve-mot-de-passe-faible.png`](docs/preuve-mot-de-passe-faible.png).

**« Quelles deux parades, côté serveur, auraient rendu ce défi impossible ? »**
1. **Une politique de mot de passe fort imposée côté serveur** (longueur,
   complexité, refus des mots de passe courants) : `admin123` serait interdit.
2. **Limiter les tentatives côté serveur** (throttling / rate-limiting +
   verrouillage temporaire après N échecs, idéalement MFA) : la force brute
   devient inexploitable. (Bonus : hachage lent type bcrypt/argon2.)

### Rempart — La requête forcée (offensif, DVWA · CSRF low)

Démonstration d'un **CSRF** : une action (changer le mot de passe admin) est
déclenchée depuis une autre page, sans jeton. Page piège servie depuis
`127.0.0.1:8899`, cible DVWA sur `127.0.0.1:4280`.

**L'attaque** — `attack.html` contient simplement :

```html
<iframe src="http://127.0.0.1:4280/vulnerabilities/csrf/?password_new=csrf-pwned&password_conf=csrf-pwned&Change=Change"></iframe>
```

En ouvrant la page, le navigateur (connecté à DVWA) envoie son cookie de session
avec cette requête GET sans jeton → le mot de passe admin change. Vérifié :
`admin/csrf-pwned` se connecte, `admin/password` est refusé. (Remis à l'état
initial ensuite.) Capture : [`docs/preuve-requete-forcee.png`](docs/preuve-requete-forcee.png).

**« Pourquoi SameSite ne protège-t-il de rien entre localhost:8000 et
localhost:4280 ? »** Parce que SameSite raisonne par **site** (schéma + domaine
enregistrable), **pas par origine** : le port ne fait pas partie du site.
`127.0.0.1:8899` et `127.0.0.1:4280` sont donc le **même site**, la requête n'est
pas « cross-site », et un cookie `SameSite=Lax/Strict` est quand même envoyé.
SameSite isole des domaines différents, jamais deux ports (ni deux apps) du même
hôte. La vraie parade CSRF : un **jeton anti-CSRF par formulaire** (synchronizer
token) vérifié côté serveur.

### Rempart — Mots de passe hachés (défense, Hermes)

Inscription, connexion et déconnexion ([`app/auth.py`](app/auth.py),
endpoints `/auth/*` dans [`app/main.py`](app/main.py)), avec un hachage **lent et
salé : Argon2id**.

- **Hachage** : `argon2.PasswordHasher()` (Argon2id par défaut, reco OWASP). Le
  sel aléatoire est inclus dans la sortie `$argon2id$v=19$m=65536,t=3,p=4$<sel>$<hash>`.
- **Stockage** : colonne `password_hash` de `users`. **Aucun mot de passe en
  clair**, ni en base, ni dans les logs (vérifié).
- **Flux testés** : register → `registered:true` ; login (bon mdp) → cookie de
  session `HttpOnly` ; `/auth/me` → l'utilisateur ; login (mauvais mdp) → `401` ;
  logout → `/auth/me` → `401`.

Hash réel en base :
`$argon2id$v=19$m=65536,t=3,p=4$VlF2PEhvzkrYae61jMpF3w$Wj3dqE+Yhjk…`

Capture : [`docs/preuve-mots-de-passe-haches.png`](docs/preuve-mots-de-passe-haches.png).

**« Pourquoi un hachage lent et salé, et pas un SHA-256 ? »** SHA-256 est un hash
généraliste conçu pour être **rapide** : une fuite de base se brute-force à des
milliards d'essais/seconde sur GPU, et sans sel deux mots de passe identiques
donnent le même hash (rainbow tables, détection des mots de passe réutilisés).
Argon2id est **lent et gourmand en mémoire** (coût réglable `m/t/p`) → très peu
d'essais/seconde même sur GPU/ASIC, et **salé** (sel aléatoire par mot de passe)
→ rainbow tables inutiles et hash différents pour un même mot de passe. Une fuite
de la base ne livre donc pas les mots de passe.

### Rempart — Connexion discrète et freinée (défense, Hermes)

Le login ne révèle pas si un e-mail existe, et les tentatives sont limitées
([`app/auth.py`](app/auth.py), `/auth/login` dans [`app/main.py`](app/main.py)).

- **Message unique** : un e-mail inconnu et un mauvais mot de passe renvoient
  exactement la même erreur — `HTTP 401 {"detail":"identifiants invalides"}`.
- **Temps égalisé** : si l'e-mail n'existe pas, on calcule quand même un hash
  Argon2id bidon (`burn_time`) → pas d'oracle temporel révélant le compte.
- **Tentatives limitées** : max 5 échecs / 5 min, par clé `email:…` **et** par clé
  `ip:…` → au-delà, `HTTP 429`. (Testé : 401 ×N puis 429.)
- **Politique de mot de passe** : **longueur minimale (12)**, pas de règles de
  composition. Un mdp trop court à l'inscription → `HTTP 400`.

Capture : [`docs/preuve-connexion-freinee.png`](docs/preuve-connexion-freinee.png).

**« Pour un compte inexistant et pour un mauvais mot de passe, que voit-on ? »**
Exactement la même chose : `HTTP 401 {"detail":"identifiants invalides"}`, corps
et code identiques, temps de réponse similaire. Impossible de distinguer « e-mail
inconnu » de « mot de passe incorrect » → pas d'énumération de comptes. Et après
quelques échecs, `HTTP 429` → la force brute est bloquée.

### Rempart — Le cookie durci (défense, Hermes)

Le cookie de session posé par `/auth/login` ([`app/main.py`](app/main.py), store dans
[`app/auth.py`](app/auth.py)) porte tous les attributs durcis :

`set-cookie: hermes_session=<jeton opaque>; HttpOnly; Secure; SameSite=Lax; Max-Age=3600; Path=/`

- **HttpOnly** : invisible au JS (`document.cookie`) → une XSS ne vole pas la session.
- **Secure** : envoyé seulement sur HTTPS → pas d'écoute réseau en clair.
- **SameSite=Lax** : pas envoyé en cross-site → défense de base anti-CSRF.
- **Max-Age=3600** : expiration côté cookie, doublée d'une **expiration côté
  serveur** (`SESSION_TTL`, jeton refusé après le délai).
- **Path=/** : portée limitée à l'app.

La valeur est un **jeton aléatoire opaque** (`secrets.token_urlsafe(32)`) ; la
correspondance jeton → utilisateur est gardée côté serveur. Un **jeton neuf** est
émis à chaque connexion (pas de fixation de session) et le **logout détruit la
session côté serveur** (`set-cookie: …; Max-Age=0` + jeton retiré du store).

Capture : [`docs/preuve-cookie-durci.png`](docs/preuve-cookie-durci.png).

**« Montre les attributs du cookie et explique chacun »** → voir le tableau
ci-dessus : HttpOnly, Secure, SameSite, Max-Age, Path, + jeton opaque tenu côté
serveur, régénéré à la connexion et détruit au logout.

### Rempart — Rôles vérifiés côté serveur (défense, Hermes)

Une route admin (`GET /admin/users`) autorisée d'après le rôle **stocké en base**,
jamais d'après le client ([`app/main.py`](app/main.py), colonne `role` de `users`).

- **Dépendances FastAPI** : `current_user` résout la session serveur → `user_id`,
  puis `get_user_by_id` **relit le rôle en base** (source autoritaire) ;
  `require_admin` renvoie `403` si `role != 'admin'`.
- **Résultats testés** sur `/admin/users` : admin → `200` (liste des comptes) ;
  user normal → `403` « accès réservé aux administrateurs » ; anonyme → `401`.
- **Le cookie ne contient aucun rôle** : juste un jeton opaque. Éditer le cookie,
  forger un header ou trafiquer le JS côté navigateur ne donne aucun accès — le
  rôle est rechargé depuis PostgreSQL à chaque requête.

Capture : [`docs/preuve-roles-serveur.png`](docs/preuve-roles-serveur.png).

**« Un utilisateur normal peut-il atteindre l'admin en bidouillant le client ? »**
Non. L'autorisation est décidée **côté serveur** : à chaque requête on relit le
rôle en base et `require_admin` refuse (403) tout rôle ≠ admin. Le client n'envoie
qu'un jeton de session opaque (pas de drapeau `isAdmin`), donc modifier le cookie,
un header ou le JavaScript ne change rien. On ne se contente pas de cacher le
bouton admin dans l'UI — on **refuse la requête sur le serveur**.

### Rempart — Chacun chez soi (défense, Hermes)

Ressource possédée (`notes`) : chaque lecture/modification **vérifie le
propriétaire** ([`app/main.py`](app/main.py), `/notes/{id}`). Changer l'id dans
l'URL ne donne rien.

La ligne qui vérifie :

```python
def _load_owned_note(note_id, user):
    note = get_note(note_id)
    if not note or note["owner_id"] != user["id"]:   # <-- contrôle de propriété
        raise HTTPException(status_code=404, detail="note introuvable")
    return note
```

- **Preuve à deux comptes** : propriétaire → `200` ; autre user via l'URL →
  `404` ; modif d'autrui (PUT) → `404` ; anonyme → `401`. On renvoie `404` (pas
  403) pour ne même pas confirmer que l'id existe chez quelqu'un d'autre.
- **Pas de mass assignment** : `POST /notes` n'accepte que `title` et `body` ;
  `owner_id` vient de la **session serveur**, `id` de la base. Un `owner_id`/`id`
  envoyé par le client est ignoré (testé : `owner_id:999,id:42` → note `id:1,
  owner_id:4`).
- **Moindre privilège** maintenu : le rôle applicatif n'a que `SELECT, INSERT,
  UPDATE` sur `notes` (pas de DELETE/DROP).

Capture : [`docs/preuve-chacun-chez-soi.png`](docs/preuve-chacun-chez-soi.png).

**« Montre la ligne qui vérifie le propriétaire. Que se passe-t-il si on
l'enlève ? »** C'est le `if … note["owner_id"] != user["id"] …` ci-dessus. Si on
l'enlève, n'importe quel utilisateur connecté lirait et modifierait la note de
n'importe qui en changeant l'id dans l'URL → faille **IDOR / Broken Access
Control** (le « panier d'un autre » côté attaque). Ce test de propriété est ce
qui transforme un id devinable en ressource protégée.

### Rempart — Anti-CSRF (défense, Hermes)

Toute action qui modifie exige un **jeton CSRF synchronizer** (lié à la session)
+ **contrôle de l'Origin** ([`app/main.py`](app/main.py), jeton dans
[`app/auth.py`](app/auth.py)). Aucune modification par GET.

```python
def csrf_protect(request, hermes_session=Cookie(None)):
    origin = request.headers.get("origin")
    if origin and origin not in ALLOWED_ORIGINS:
        raise HTTPException(403, "origine non autorisée")
    if not csrf_ok(hermes_session, request.headers.get("x-csrf-token")):
        raise HTTPException(403, "jeton CSRF manquant ou invalide")

@app.post("/notes", dependencies=[Depends(csrf_protect)])    # modifie → protégé
@app.put("/notes/{id}", dependencies=[Depends(csrf_protect)])# modifie → protégé
@app.get("/notes/{id}")                                      # lecture seule
```

- Le client récupère son jeton via `GET /auth/csrf` et le renvoie dans l'en-tête
  `X-CSRF-Token`. Comparaison à temps constant (`secrets.compare_digest`).
- **Preuve** : `POST /notes` **sans** jeton → `403` ; avec le bon jeton → `200` ;
  jeton faux → `403` ; bon jeton mais `Origin: https://evil.example` → `403`.
- Les mutations sont en `POST`/`PUT`, jamais en `GET`.

Capture : [`docs/preuve-anti-csrf.png`](docs/preuve-anti-csrf.png).

**« Montre la requête refusée sans jeton. Pourquoi un GET ne doit-il rien
modifier ? »** La requête refusée : `POST /notes` sans `X-CSRF-Token` → `403`
(même action, même cookie, mais sans le jeton). Un **GET** est « sûr » par
définition HTTP et le navigateur l'émet automatiquement en cross-site (`<img
src>`, lien, préchargement) avec les cookies, sans jeton ni préflight CORS : si un
GET modifiait l'état, n'importe quel site pourrait déclencher l'action juste en
incluant l'URL (CSRF trivial), sans compter cache/logs/préchargement/favoris.
Donc toute modification passe par POST/PUT + jeton CSRF, et le GET reste en
lecture seule.

### Rempart — La double clé · 2FA TOTP (défense, Hermes)

Authentification à deux facteurs par **TOTP** (`pyotp`), endpoints `/auth/2fa/*`
dans [`app/main.py`](app/main.py), stockage dans [`app/db.py`](app/db.py).

- **Activation par QR** : `POST /auth/2fa/setup` génère un secret et renvoie l'URI
  `otpauth://` (→ QR dans l'app d'authentification) + 8 **codes de secours**
  (affichés une seule fois). Activation confirmée par un premier code
  (`POST /auth/2fa/confirm`) → prouve que le QR a été scanné.
- **Code demandé à la connexion** : si la 2FA est active, le mot de passe seul →
  `401`. `pyotp.TOTP(secret).verify(code, valid_window=1)` tolère ±30 s.
- **Codes de secours** : hachés en Argon2id (comme des mots de passe), à **usage
  unique** (colonne `used`). Testé : mdp seul → 401 ; mdp+mauvais → 401 ;
  mdp+bon TOTP → 200 ; mdp+code de secours → 200 ; même code réutilisé → 401.
- **Moindre privilège** : le rôle applicatif n'a qu'un `UPDATE (totp_secret,
  totp_enabled)` sur `users` (droit colonne), + `SELECT/INSERT/UPDATE` sur
  `backup_codes`.

Capture : [`docs/preuve-double-cle.png`](docs/preuve-double-cle.png).

**« Où est stocké le secret TOTP, et que se passe-t-il si l'utilisateur perd son
téléphone ? »** Le secret (la graine partagée avec l'app d'authentification) est
stocké **côté serveur** en base (`users.totp_secret`), jamais chez le client ;
c'est la même graine que celle encodée dans le QR (en prod, à chiffrer au repos).
Téléphone perdu → l'utilisateur se connecte avec un **code de secours** (haché, à
usage unique), puis coupe la 2FA (`/auth/2fa/disable`, qui efface le secret et
invalide les anciens codes) et ré-enrôle un nouveau secret. Sans code de secours,
reset par un administrateur.

### Labo — MD5 contre bcrypt (La Salle du Trésor)

Labo d'attaque sur la liste fournie par le prof (dépôt `Edofo/efrei-secu-j4-labo` :
10 hashes MD5 non salés + wordlist de 15 mots). Comparaison du temps de craquage.

- **Débit de hachage** : MD5 ≈ **3 248 164 h/s** vs bcrypt (coût 10) ≈ **23,9 h/s**
  → bcrypt ~**136 000× plus lent** (une attaque d'1 s sur MD5 ≈ 2 jours sur bcrypt).
- **Cassage par dictionnaire, côte à côte** (mêmes 10 comptes, même wordlist) :
  MD5 **8/10 en ~0 ms** (table précalculée réutilisable) ; bcrypt **8/10 en 3,10 s**
  (74 vérifications, pour 10 comptes seulement). Les 2 manquants (`india`,
  `juliet`) ne sont pas dans la wordlist.

Capture : [`docs/preuve-md5-vs-bcrypt.png`](docs/preuve-md5-vs-bcrypt.png).

**« Pourquoi bcrypt résiste-t-il autant mieux ? Qu'apporte le sel ? »** Deux
raisons combinées : (1) bcrypt est **lent par conception** (facteur de coût
réglable), ~136 000× plus lent que MD5 par essai → force brute et dictionnaire
impraticables ; (2) il est **salé** (sel aléatoire unique stocké avec le hash) →
les tables précalculées/rainbow ne servent à rien (il faudrait une table par sel),
deux mots de passe identiques donnent des hash différents, donc on ne peut pas
casser toute la base d'un coup ni repérer les mots de passe réutilisés. Le sel ne
ralentit pas le calcul : il casse la **mutualisation** de l'attaque. Pour Hermes
on utilise d'ailleurs **Argon2id** (lent + salé), même principe en plus fort.

### Labo — La crypto bizarre · défi Weird Crypto (Juice Shop)

Défi **Weird Crypto** (Cryptographic Issues) résolu sur l'instance locale
(localhost:3000) : on signale un algorithme/une lib que la boutique ne devrait
pas utiliser. Résolu en postant un feedback mentionnant des choix crypto à
proscrire (`z85/base85`, `md5`).

```
POST /api/Feedbacks {"comment":"stop using z85/base85 and md5 …","rating":1, +captcha} → 201
GET  /api/Challenges → "Weird Crypto" : solved: true
```

Capture : [`docs/preuve-crypto-bizarre.png`](docs/preuve-crypto-bizarre.png) (carte verte sur le tableau des scores).

**« Hacher, chiffrer, encoder : lequel est Base64, et pourquoi n'est-ce pas une
protection ? »** **Base64 est un encodage**, pas de la crypto : il transforme des
octets en texte imprimable pour le transport (URL, e-mail, JSON), **sans clé ni
secret** → n'importe qui décode en une ligne (`base64 -d`). Donc aucune
protection. À distinguer : **hacher** (sens unique, ex. Argon2id — vérifier un mot
de passe sans le stocker, pas de « déhachage ») ; **chiffrer** (réversible
**uniquement avec la clé**, ex. AES — confidentialité) ; **encoder** (réversible
par tout le monde — juste un changement de forme). Le défi pointe des choix
bizarres de Juice Shop (z85/base85, MD5) : un encodage ou un hash rapide utilisé
là où il faudrait du vrai chiffrement ou un hash lent salé.

### Labo — La clé enfouie (La Salle du Trésor)

Dépôt d'exercice (`Edofo/efrei-secu-j4-labo` → `depot-cle-enfouie.tar.gz`) : une
clé d'API commitée en dur puis « retirée », mais toujours dans l'historique Git.

- **gitleaks** : `gitleaks detect --source . --no-banner` → 5 commits scannés,
  **2 fuites**, dont la clé `sk_test_EXERCICE_8f3b1c7d9e2a4056b1d8c3f0a7e6d5b4`
  (`config.js:4`).
- **Commit qui l'a introduite** : `bb6c205` « Ajout de la configuration (clé
  API) ». **Commit qui l'a « retirée »** : `014e780` « Lire la clé depuis
  l'environnement ». La version courante lit la clé depuis l'env — propre en
  apparence, mais `bb6c205` contient toujours la clé.
- **Remédiation (bon ordre)** : (1) **révoquer/faire tourner** la clé chez le
  fournisseur d'abord ; (2) purger l'historique (`git filter-repo`, BFG) si
  besoin ; (3) prévenir : secret hors du code (env/coffre), `.gitignore` sur
  `.env`, scanner de secrets en pre-commit/CI.

Capture : [`docs/preuve-cle-enfouie.png`](docs/preuve-cle-enfouie.png).

**« La clé est supprimée du dernier commit : pourquoi est-elle toujours
compromise ? »** Parce que Git n'oublie rien : « supprimer » la clé dans un commit
ultérieur ne change que HEAD ; le commit `bb6c205` contient toujours la clé
(`git show bb6c205`, `git log -p | grep sk_test`, gitleaks la ressortent). Et dès
qu'une clé a été poussée quelque part — même dépôt privé, même supprimée ensuite —
elle doit être considérée comme **brûlée** (clonée/forkée/mise en cache). La seule
mesure qui protège vraiment est la **rotation** (révoquer + réémettre) ; purger
l'historique est un complément, pas un substitut.

### Rempart — HTTPS en local (Caddy + mkcert)

L'app Hermes est servie en **HTTPS** par un reverse proxy **Caddy** devant FastAPI,
avec des certificats **mkcert**, une redirection **HTTP→HTTPS** et l'en-tête **HSTS**.

- **Certificat mkcert** : `mkcert localhost 127.0.0.1 ::1` → `caddy/certs/`
  (hors git, cf. `.gitignore`), servi par Caddy (`tls /certs/localhost+2.pem …`).
  `curl --cacert "$(mkcert -CAROOT)/rootCA.pem" https://localhost/` → 200,
  `ssl_verify_result=0` (chaîne vérifiée).
- **Redirection HTTP→HTTPS** : `http://localhost/…` → `301 Moved Permanently`,
  `Location: https://localhost/…`.
- **HSTS** : réponse HTTPS → `strict-transport-security: max-age=31536000; includeSubDomains`.

Mise en place (certs à régénérer localement, non versionnés) :

```bash
brew install mkcert
mkdir -p caddy/certs && cd caddy/certs && mkcert localhost 127.0.0.1 ::1
docker compose up -d        # service caddy sur 127.0.0.1:80 et :443
```

Capture : [`docs/preuve-https-local.png`](docs/preuve-https-local.png).

**« Que garantit TLS, que ne garantit-il pas ? Que fait HSTS en plus ? »** TLS garantit,
**sur le réseau et pendant le transport** : la **confidentialité** (trafic chiffré),
l'**intégrité** (altération détectée) et l'**authenticité du serveur** (le certificat
prouve qu'on parle au bon serveur) → protège contre l'écoute et le MITM. Il **ne garantit
pas** : la sécurité de l'app (une faille reste exploitable en HTTPS), les données **au
repos**, l'identité du client (sauf mTLS), ni la **toute première requête** si l'utilisateur
tape `http://` (fenêtre de *SSL stripping*). **HSTS** ferme ce dernier trou : le navigateur
mémorise « ce domaine = HTTPS uniquement » pendant `max-age` et passe directement en HTTPS
sans requête en clair ; `includeSubDomains` étend la règle. HSTS ne chiffre rien — il
empêche le *downgrade*, en complément de TLS.

### Rempart — CORS fermé (liste blanche stricte)

Le front est servi en **même origine** que l'API (FastAPI sert le HTML et le JSON).
CORS configuré via `CORSMiddleware` en **liste blanche d'origines exactes** — jamais
`allow_origins=["*"]`, jamais l'origine reflétée, jamais `null` :

```python
app.add_middleware(
    CORSMiddleware,
    allow_origins=sorted(ALLOWED_ORIGINS),  # origines exactes, pas de wildcard
    allow_credentials=True,                  # sûr : liste exacte (jamais "*")
    allow_methods=["GET", "POST", "PUT"],
    allow_headers=["Content-Type", "X-CSRF-Token"],
)
```

Comportement vérifié (via Caddy, HTTPS) :

| Requête | `Access-Control-Allow-Origin` | Verdict |
|---|---|---|
| `Origin: https://localhost` (autorisée) | `https://localhost` | echo exact ✓ |
| `Origin: https://evil.example` | *(aucun)* | rien ✓ |
| `Origin: null` | *(aucun)* | rien ✓ |
| Préflight OPTIONS, origine étrangère | *(aucun)* → 400 | refusé ✓ |
| Préflight OPTIONS, origine autorisée | `https://localhost` → 200 | autorisé ✓ |

Capture : [`docs/preuve-cors-ferme.png`](docs/preuve-cors-ferme.png).

**« CORS protège-t-il ton app ? Qu'est-ce qu'il assouplit, exactement ? »** **Non**,
CORS ne protège pas l'app : ce n'est pas un contrôle d'accès serveur, la requête arrive
quand même (curl/Postman/un autre serveur ignorent CORS — il ne vit que dans le
navigateur), il n'empêche pas un CSRF et n'authentifie personne. Ce que CORS **assouplit**,
c'est la **Same-Origin Policy du navigateur** : par défaut le JS de l'origine A ne peut
pas *lire* la réponse d'une requête vers l'origine B ; CORS est le mécanisme par lequel B
dit « j'autorise A à lire mes réponses » (`Access-Control-Allow-Origin`). Donc CORS
n'ajoute pas de sécurité, il en **retire de façon contrôlée** : permissif (`*` ou origine
reflétée + credentials) → tes réponses deviennent lisibles par n'importe quel site
(faille) ; strict (liste blanche exacte) → seules des origines de confiance lisent. En
résumé, CORS contrôle **qui peut lire** tes réponses en JS, pas qui envoie la requête ni
l'accès aux données (ça, c'est l'auth + CSRF, côté serveur).

### Rempart — Les en-têtes de sécurité

Un middleware FastAPI pose les en-têtes de sécurité sur **chaque réponse** (HSTS
reste géré par Caddy en amont) :

```
Content-Security-Policy: default-src 'self'; script-src 'self';
  style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none';
  base-uri 'self'; form-action 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()
```

`curl -I` les montre ; l'app marche toujours (page `greet` rendue sous la CSP —
un seul template, styles inline, aucun script → `script-src 'self'` ne casse rien).

Capture : [`docs/preuve-entetes-securite.png`](docs/preuve-entetes-securite.png).

**« Lis ta CSP à voix haute : qu'autorise-t-elle, et que bloque-t-elle ? »** Elle
**n'autorise** que des ressources de **notre origine** (plus les styles inline et les
images `data:`). Directive par directive : `default-src 'self'` (tout vient de chez
nous par défaut, les domaines tiers sont bloqués) ; `script-src 'self'` **bloque le JS
inline, `eval` et les scripts externes** → cœur de la défense anti-XSS (un `<script>`
injecté ne s'exécute pas) ; `style-src 'self' 'unsafe-inline'` tolère les styles inline
(cosmétique, pas d'exécution JS) ; `object-src 'none'` coupe les plugins ; `base-uri`
et `form-action` à `'self'` empêchent le détournement de `<base>` et l'envoi de
formulaires vers un site tiers ; `frame-ancestors 'none'` interdit le framing →
**anti-clickjacking**. Les autres en-têtes complètent : `nosniff` (pas de devinette
MIME), `Referrer-Policy: no-referrer` (pas de fuite d'URL), `Permissions-Policy`
(caméra/micro/géoloc coupés).

### Rempart — Dépôt sans secret

`gitleaks` passe sur **tout l'historique** du dépôt Hermes : **aucun constat**.

```
$ gitleaks detect --source . --no-banner -v
INF 3 commits scanned.
INF no leaks found        # exit 0
```

Les secrets vivent **hors du dépôt** :
- `.gitignore` ignore `.env`, `caddy/certs/` (clés mkcert), `__pycache__/`, `.venv/`,
  `.idea/`. `git ls-files | grep -E '\.env$|caddy/certs|\.pem'` → vide.
- `.env.example` est à jour avec **uniquement des placeholders**
  (`change-me-admin`, `change-me-app`) — aucune valeur réelle. Le vrai `.env` reste
  local ; `docker-compose` lit les `${...}`.

Capture : [`docs/preuve-depot-sans-secret.png`](docs/preuve-depot-sans-secret.png).

**« Un secret a fuité dans un commit d'hier : que fais-tu, dans quel ordre ? »** Dans
l'ordre, la **rotation d'abord** (la fuite est immédiate et irréversible) :
1. **Révoquer / faire tourner le secret** chez le fournisseur tout de suite — un secret
   poussé est brûlé (même privé, même supprimé ensuite) ; c'est la seule étape qui protège.
2. **Retirer le secret du code courant** (lecture depuis l'environnement / un coffre),
   puis commiter la version propre.
3. **Purger l'historique** (`git filter-repo` ou BFG, `git push --force`, prévenir
   l'équipe qui re-clone) — utile, mais ne remplace pas la rotation.
4. **Prévenir la récidive** : `.gitignore`, `.env.example` en placeholders, scanner de
   secrets (gitleaks) en pre-commit et en CI.

Le piège : « je supprime le secret dans un nouveau commit » ne suffit jamais — l'ancien
commit le contient toujours. Un secret est compromis dès qu'il a touché le dépôt.

### Interface web — frontend React (console de démo)

Le front est une **application React (Vite)**, dont le code source vit dans
[`frontend/`](frontend/). Le build est écrit dans `app/static/` et **servi en même
origine** que l'API par FastAPI (monté sur `/static`, `index.html` à la racine `/`).
Même origine = les cookies de session partent seuls, la CSP, le CORS strict et les
en-têtes s'appliquent, et les scripts sont chargés depuis `'self'` (bundle externe,
**aucun script inline** → conforme à `script-src 'self'`).

Reconstruire le front après une modif de `frontend/` :

```bash
cd frontend && npm install && npm run build   # écrit dans ../app/static
```

La console couvre **les 8 briques** du livrable :

| # | Brique | Où, dans l'app |
|---|---|---|
| 01 | Comptes (inscription / connexion / déconnexion) | onglet Connexion, `/auth/*` |
| 02 | Deux rôles + page admin réservée | onglet **Administration** (admin seul), `/admin/users` |
| 03 | Ressource à soi (CRUD complet, dont **suppression**) | onglet **Mes notes**, `/notes` (POST/GET/PUT/DELETE) |
| 04 | **Texte partagé**, lu par les autres | onglet **Mur partagé**, `/messages` |
| 05 | Recherche (filtre base) | onglet **Recherche**, `/api/search` |
| 06 | Upload (avatar / pièce jointe) | onglet **Profil**, `/upload` |
| 07 | API JSON (≥ 2 routes) | toute l'API (voir Swagger `/docs`) |
| 08 | **Champ sensible chiffré** (AES-256-GCM) | onglet **Profil** → Téléphone, `/auth/profile` |

Le **champ sensible** (téléphone) est **chiffré au repos en AES-256-GCM**
([`app/crypto.py`](app/crypto.py)) : clé **hors du code** (variable d'environnement
`ENCRYPTION_KEY`), **IV neuf** à chaque chiffrement, étiquette d'intégrité GCM, et
**version de clé** stockée pour la rotation. La base ne contient que le chiffré ;
seul le propriétaire le relit déchiffré (`GET /auth/profile`), et `/auth/me` n'en
expose qu'une version **masquée**.

**Comptes de démo** (locaux, seedés, sans valeur réelle — pour la démo uniquement) :

| Compte | E-mail | Mot de passe | Rôle |
|---|---|---|---|
| Alice | `alice@hermes.local` | `AdminForteresse2024` | admin |
| Bob | `bob@hermes.local` | `MembreForteresse2024` | user |

**Lancer la démo (HTTPS de confiance)** :

```bash
mkcert -install                 # fait confiance à la CA locale (une fois, demande le mot de passe)
docker compose up -d            # app + caddy + db
```

Puis ouvrir **https://localhost** (certificat vert). Le cookie de session est
`Secure` : la démo se fait en HTTPS. Pour un test rapide sans HTTPS de confiance,
`APP_ENV=development docker compose up -d` relâche le `Secure` et l'app est
accessible sur `http://localhost:8000` (ne jamais utiliser ce mode en production).
