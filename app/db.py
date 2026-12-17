import os

import psycopg
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]


def _connect():
    # row_factory=dict_row : les résultats sortent en dictionnaires {colonne: valeur}.
    return psycopg.connect(DATABASE_URL, connect_timeout=3, row_factory=dict_row)


def check_database():
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT 1")
        cur.fetchone()


def find_user_by_email(email: str):
    """Cherche un compte par e-mail.

    Requête PARAMÉTRÉE : le texte SQL est fixe, et la donnée (email) est passée
    séparément dans le tuple (email,). psycopg l'envoie à PostgreSQL comme une
    VALEUR, jamais collée dans la requête. Un `' OR '1'='1` saisi ici est donc
    traité comme un e-mail littéral : aucune ligne ne correspond, rien d'anormal.
    """
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT id, email, display_name FROM users WHERE email = %s",
            (email,),  # <-- la donnée, séparée de la requête
        )
        return cur.fetchone()


def create_user(email: str, display_name: str, password_hash: str):
    """Crée un compte. On stocke le HASH du mot de passe, jamais le mot de passe.

    Requête paramétrée : email, nom et hash passent comme valeurs (%s), séparés
    du texte SQL.
    """
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO users (email, display_name, password_hash) "
            "VALUES (%s, %s, %s) RETURNING id, email, display_name",
            (email, display_name, password_hash),
        )
        row = cur.fetchone()
        conn.commit()
        return row


def get_auth_by_email(email: str):
    """Récupère le hash stocké pour vérifier une connexion (jamais renvoyé au client)."""
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT id, email, display_name, password_hash FROM users WHERE email = %s",
            (email,),
        )
        return cur.fetchone()


def get_user_by_id(user_id: int):
    """Relit l'utilisateur ET son rôle depuis la base : c'est la SOURCE AUTORITAIRE.

    Le rôle n'est jamais lu depuis le cookie ou le client : on le recharge en base
    à chaque requête protégée, pour qu'un client ne puisse pas se déclarer admin.
    """
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT id, email, display_name, role FROM users WHERE id = %s",
            (user_id,),
        )
        return cur.fetchone()


def create_note(owner_id: int, title: str, body: str):
    """Crée une note. owner_id vient de la SESSION serveur, jamais du client
    (anti mass-assignment : le propriétaire n'est pas un champ que l'on accepte)."""
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO notes (owner_id, title, body) VALUES (%s, %s, %s) "
            "RETURNING id, owner_id, title, body",
            (owner_id, title, body),
        )
        row = cur.fetchone()
        conn.commit()
        return row


def list_notes_by_owner(owner_id: int):
    """Liste les notes d'UN utilisateur (filtrées par propriétaire côté base).

    Le owner_id vient de la session serveur : on ne liste jamais les notes d'autrui.
    """
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT id, owner_id, title, body FROM notes "
            "WHERE owner_id = %s ORDER BY id DESC",
            (owner_id,),
        )
        return cur.fetchall()


def get_note(note_id: int):
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT id, owner_id, title, body FROM notes WHERE id = %s",
            (note_id,),
        )
        return cur.fetchone()


def update_note(note_id: int, title: str, body: str):
    """Met à jour SEULEMENT le titre et le corps (pas owner_id, pas id)."""
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE notes SET title = %s, body = %s WHERE id = %s "
            "RETURNING id, owner_id, title, body",
            (title, body, note_id),
        )
        row = cur.fetchone()
        conn.commit()
        return row


def delete_note(note_id: int):
    """Supprime une note (la propriété est vérifiée côté API avant l'appel)."""
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM notes WHERE id = %s", (note_id,))
        conn.commit()


def get_password_hash(user_id: int):
    """Relit le hash du mot de passe (jamais renvoyé au client).

    Sert à RE-CONFIRMER une action irréversible : avant d'effacer un compte, on
    exige le mot de passe à nouveau — une session seule ne suffit pas.
    """
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT password_hash FROM users WHERE id = %s", (user_id,))
        row = cur.fetchone()
        return row["password_hash"] if row else None


def delete_account(user_id: int):
    """RGPD — « Effacer pour de vrai » : efface TOUTES les données personnelles.

    Pas un drapeau « supprimé » qui laisserait les données en base : on fait de
    VRAIS DELETE. Les clés étrangères (notes, codes de secours, messages) pointent
    vers users SANS ON DELETE CASCADE, donc on supprime les enfants D'ABORD, puis
    la ligne du compte — le tout dans UNE SEULE transaction : si une étape échoue,
    rien n'est validé (tout ou rien), jamais d'effacement à moitié fait.

    Ce qui disparaît : les notes, les codes de secours 2FA, les messages du mur,
    puis le compte lui-même (e-mail, nom, hash du mot de passe, téléphone CHIFFRÉ,
    secret 2FA). Les fichiers téléversés ne sont rattachés à AUCUN compte en base
    (anonymes par minimisation) : il n'y a donc rien de personnel à y effacer.
    """
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM notes WHERE owner_id = %s", (user_id,))
        cur.execute("DELETE FROM backup_codes WHERE user_id = %s", (user_id,))
        cur.execute("DELETE FROM messages WHERE author_id = %s", (user_id,))
        cur.execute("DELETE FROM users WHERE id = %s", (user_id,))
        conn.commit()


# --- Texte PARTAGÉ : un message écrit par un utilisateur, lu par tous les
#     utilisateurs connectés (mur public). On garde le lien vers l'auteur. ---
def create_message(author_id: int, body: str):
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO messages (author_id, body) VALUES (%s, %s) "
            "RETURNING id, author_id, body, created_at",
            (author_id, body),
        )
        row = cur.fetchone()
        conn.commit()
        return row


def list_messages(limit: int = 100):
    """Liste les messages partagés, avec le nom de l'auteur (jointure)."""
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT m.id, m.body, m.created_at, u.display_name AS author "
            "FROM messages m JOIN users u ON u.id = m.author_id "
            "ORDER BY m.id DESC LIMIT %s",
            (limit,),
        )
        return cur.fetchall()


# --- Champ SENSIBLE chiffré au repos (AES-256-GCM). On ne stocke que le
#     chiffré ; le déchiffrement se fait dans l'app, avec la clé de l'environnement. ---
def set_user_phone_enc(user_id: int, phone_enc: str | None):
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("UPDATE users SET phone_enc = %s WHERE id = %s", (phone_enc, user_id))
        conn.commit()


def get_user_phone_enc(user_id: int):
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT phone_enc FROM users WHERE id = %s", (user_id,))
        row = cur.fetchone()
        return row["phone_enc"] if row else None


def set_totp_secret(user_id: int, secret: str):
    """Enregistre le secret TOTP (pas encore activé) pour l'utilisateur."""
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE users SET totp_secret = %s, totp_enabled = false WHERE id = %s",
            (secret, user_id),
        )
        conn.commit()


def enable_totp(user_id: int):
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("UPDATE users SET totp_enabled = true WHERE id = %s", (user_id,))
        conn.commit()


def disable_totp(user_id: int):
    """Perte de téléphone : on efface le secret et on désactive la 2FA."""
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE users SET totp_secret = NULL, totp_enabled = false WHERE id = %s",
            (user_id,),
        )
        cur.execute("UPDATE backup_codes SET used = true WHERE user_id = %s", (user_id,))
        conn.commit()


def get_totp(user_id: int):
    """Retourne (totp_secret, totp_enabled) pour l'utilisateur."""
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT totp_secret, totp_enabled FROM users WHERE id = %s", (user_id,)
        )
        return cur.fetchone()


def add_backup_codes(user_id: int, code_hashes: list[str]):
    with _connect() as conn, conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO backup_codes (user_id, code_hash) VALUES (%s, %s)",
            [(user_id, h) for h in code_hashes],
        )
        conn.commit()


def get_unused_backup_codes(user_id: int):
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT id, code_hash FROM backup_codes WHERE user_id = %s AND used = false",
            (user_id,),
        )
        return cur.fetchall()


def mark_backup_code_used(code_id: int):
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("UPDATE backup_codes SET used = true WHERE id = %s", (code_id,))
        conn.commit()


def search_users(q: str):
    """Recherche par nom (défi bonus) — paramétrée elle aussi.

    Le motif ILIKE est construit en Python (`%q%`) puis passé comme VALEUR via
    %s. Les caractères spéciaux SQL dans `q` restent des caractères, pas du code.
    """
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT id, email, display_name FROM users "
            "WHERE display_name ILIKE %s ORDER BY id",
            (f"%{q}%",),  # <-- la donnée, séparée de la requête
        )
        return cur.fetchall()
