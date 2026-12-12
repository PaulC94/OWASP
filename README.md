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
- Outil : Claude (assistant), pour générer le squelette Docker + FastAPI.
- Ce qui a été fait par l'IA : structure de départ, `docker-compose`, route `/health`.
- Ce qu'on a vérifié / modifié nous-mêmes : [à compléter par ton groupe].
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
