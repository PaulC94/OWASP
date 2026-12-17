#!/bin/bash
# Script d'initialisation exécuté UNE SEULE FOIS par Postgres, au premier
# démarrage (volume vide). Il crée le schéma, des données de démo, et surtout
# un compte applicatif AU MOINDRE PRIVILÈGE que l'app utilise à l'exécution.
set -e

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<-EOSQL
    -- Schéma minimal
    CREATE TABLE IF NOT EXISTS users (
        id            BIGSERIAL PRIMARY KEY,
        email         TEXT UNIQUE NOT NULL,
        display_name  TEXT NOT NULL,
        password_hash TEXT,             -- hash Argon2id (sel inclus), jamais le mdp en clair
        role          TEXT NOT NULL DEFAULT 'user', -- rôle vérifié CÔTÉ SERVEUR
        totp_secret   TEXT,                         -- secret TOTP (2FA), null si pas de 2FA
        totp_enabled  BOOLEAN NOT NULL DEFAULT false
    );

    -- Codes de secours 2FA : HACHÉS (comme des mots de passe), à usage unique.
    CREATE TABLE IF NOT EXISTS backup_codes (
        id        BIGSERIAL PRIMARY KEY,
        user_id   BIGINT NOT NULL REFERENCES users(id),
        code_hash TEXT NOT NULL,
        used      BOOLEAN NOT NULL DEFAULT false
    );

    -- Comptes de DÉMONSTRATION locaux (seedés une seule fois, au 1er démarrage,
    -- quand le volume est vide — donc un contexte de dev, pas de prod).
    -- Les mots de passe ne sont stockés et versionnés que sous forme de HASH
    -- Argon2id (sens unique) : le dépôt ne contient AUCUN mot de passe en clair,
    -- et un hash ne permet pas de se connecter. En production : pas de seed de
    -- démo (ou mot de passe initial aléatoire via un secret NON versionné).
    INSERT INTO users (email, display_name, role, password_hash) VALUES
        ('alice@hermes.local', 'Alice', 'admin',
         '\$argon2id\$v=19\$m=65536,t=3,p=4\$2dMA71tNFuoxNvBbyLHhyw\$E3VL6JPzEBErhPILsBblrfwGqb391PCVuLEg78NG1bI'),
        ('bob@hermes.local',   'Bob',   'user',
         '\$argon2id\$v=19\$m=65536,t=3,p=4\$jGU1FVEVw4hajCx3xH6LHg\$EvgisEkQIRF/4esprH5nGtpOVji/W1F7WPD8RjKmYBk')
    ON CONFLICT (email) DO NOTHING;

    -- Ressources possédées : chaque note appartient à un utilisateur.
    CREATE TABLE IF NOT EXISTS notes (
        id       BIGSERIAL PRIMARY KEY,
        owner_id BIGINT NOT NULL REFERENCES users(id),
        title    TEXT NOT NULL,
        body     TEXT NOT NULL DEFAULT ''
    );

    -- Texte PARTAGÉ : écrit par un utilisateur, lu par tous (mur public).
    CREATE TABLE IF NOT EXISTS messages (
        id         BIGSERIAL PRIMARY KEY,
        author_id  BIGINT NOT NULL REFERENCES users(id),
        body       TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );

    -- Champ SENSIBLE chiffré au repos (AES-256-GCM) : on ne stocke que le chiffré.
    ALTER TABLE users ADD COLUMN IF NOT EXISTS phone_enc TEXT;

    -- Compte applicatif : LOGIN simple, NOSUPERUSER, NOCREATEDB, NOCREATEROLE.
    DO \$\$
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${APP_DB_USER}') THEN
            CREATE ROLE ${APP_DB_USER} LOGIN PASSWORD '${APP_DB_PASSWORD}'
                NOSUPERUSER NOCREATEDB NOCREATEROLE;
        END IF;
    END
    \$\$;

    -- Moindre privilège : juste ce qu'il faut, rien de plus.
    REVOKE ALL ON ALL TABLES IN SCHEMA public FROM ${APP_DB_USER};
    GRANT CONNECT ON DATABASE ${POSTGRES_DB} TO ${APP_DB_USER};
    GRANT USAGE ON SCHEMA public TO ${APP_DB_USER};
    GRANT SELECT, INSERT ON users TO ${APP_DB_USER};
    GRANT USAGE, SELECT ON SEQUENCE users_id_seq TO ${APP_DB_USER};
    -- Notes : la ressource possédée a un CRUD complet (dont DELETE = suppression).
    GRANT SELECT, INSERT, UPDATE, DELETE ON notes TO ${APP_DB_USER};
    GRANT USAGE, SELECT ON SEQUENCE notes_id_seq TO ${APP_DB_USER};
    GRANT SELECT, INSERT, UPDATE ON backup_codes TO ${APP_DB_USER};
    GRANT USAGE, SELECT ON SEQUENCE backup_codes_id_seq TO ${APP_DB_USER};
    -- Messages partagés : lire et écrire (pas de DELETE : on ne réécrit pas le mur).
    GRANT SELECT, INSERT ON messages TO ${APP_DB_USER};
    GRANT USAGE, SELECT ON SEQUENCE messages_id_seq TO ${APP_DB_USER};
    -- UPDATE limité AUX COLONNES 2FA + téléphone chiffré (pas role/email/hash).
    GRANT UPDATE (totp_secret, totp_enabled, phone_enc) ON users TO ${APP_DB_USER};
    -- RGPD « Effacer pour de vrai » : le droit à l'effacement exige de pouvoir
    -- SUPPRIMER le compte et ses données. On accorde DELETE UNIQUEMENT là où il
    -- le faut (users, backup_codes, messages ; notes l'a déjà). L'endpoint
    -- DELETE /auth/me n'efface JAMAIS que le compte APPELANT (id tiré de la
    -- session) : le GRANT est la capacité, la logique applicative la borne à soi.
    GRANT DELETE ON users, backup_codes, messages TO ${APP_DB_USER};
    -- Pas de DROP, pas de création de table, pas de superuser.
EOSQL
