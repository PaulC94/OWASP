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