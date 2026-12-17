"""Hachage des mots de passe (Argon2id) + sessions serveur.

On ne stocke JAMAIS le mot de passe : seulement un hash Argon2id, lent et salé.
Argon2 génère un sel aléatoire par mot de passe et l'inclut dans la chaîne de
sortie ($argon2id$...$<sel>$<hash>), donc deux mots de passe identiques donnent
des hash différents, et une rainbow table est inutile.
"""
import secrets
import time

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError

# Paramètres par défaut d'argon2-cffi = Argon2id (recommandation OWASP).
_ph = PasswordHasher()

# Politique de mot de passe : LONGUEUR minimale, pas de règles de composition.
# (OWASP : la longueur protège mieux que « 1 majuscule + 1 chiffre + 1 symbole ».)
MIN_PASSWORD_LENGTH = 12

# Hash bidon : sert à « brûler » le même temps CPU quand l'e-mail n'existe pas,
# pour que la réponse mette autant de temps qu'avec un vrai compte (pas d'oracle
# temporel révélant l'existence d'un e-mail).
_DUMMY_HASH = _ph.hash("timing-equalizer-not-a-real-password")


def hash_password(password: str) -> str:
    """Retourne un hash Argon2id (sel inclus). Lent volontairement."""
    return _ph.hash(password)


def burn_time(password: str) -> None:
    """Vérifie contre un hash bidon : même coût que verify_password, résultat ignoré."""
    try:
        _ph.verify(_DUMMY_HASH, password)
    except Exception:
        pass


def verify_password(stored_hash: str, password: str) -> bool:
    """Vérifie un mot de passe contre le hash stocké, sans jamais le déchiffrer.

    Un compte sans hash (ex. compte seedé sans mot de passe) renvoie False
    proprement — jamais d'erreur 500, et pas d'indice pour l'énumération.
    """
    if not stored_hash:
        return False
    try:
        return _ph.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


# --- Sessions serveur : un jeton opaque -> (user_id, expiration). ---
# (En mémoire : suffisant pour la démo ; en prod on utiliserait Redis/DB.)
# Le jeton est stocké CÔTÉ SERVEUR : le cookie ne contient qu'un identifiant
# aléatoire opaque, jamais de données utilisateur.
SESSION_TTL = 3600  # 1 h : expiration côté serveur ET côté cookie

_sessions: dict[str, dict] = {}


def new_session(user_id: int) -> str:
    """Crée une session avec un identifiant NEUF (régénéré à chaque connexion).

    Comme un nouveau jeton aléatoire est émis à chaque login, un identifiant posé
    avant la connexion ne devient jamais valide : pas de fixation de session.
    On génère aussi un jeton anti-CSRF propre à la session (synchronizer token).
    """
    token = secrets.token_urlsafe(32)
    _sessions[token] = {
        "user_id": user_id,
        "expires": time.time() + SESSION_TTL,
        "csrf": secrets.token_urlsafe(32),  # jeton anti-CSRF lié à la session
    }
    return token


def session_csrf(token: str | None):
    """Retourne le jeton anti-CSRF de la session (ou None si pas de session valide)."""
    if not token:
        return None
    rec = _sessions.get(token)
    if not rec or time.time() > rec["expires"]:
        return None
    return rec["csrf"]


def csrf_ok(session_token: str | None, submitted: str | None) -> bool:
    """Vrai si le jeton soumis correspond à celui de la session (comparaison
    à temps constant pour ne pas fuiter d'information par le timing)."""
    expected = session_csrf(session_token)
    if not expected or not submitted:
        return False
    return secrets.compare_digest(expected, submitted)


def session_user_id(token: str | None):
    if not token:
        return None
    rec = _sessions.get(token)
    if not rec:
        return None
    if time.time() > rec["expires"]:        # expiration côté serveur
        _sessions.pop(token, None)
        return None
    return rec["user_id"]


def end_session(token: str | None) -> None:
    """Détruit la session CÔTÉ SERVEUR (le jeton ne vaut plus rien, même renvoyé)."""
    if token:
        _sessions.pop(token, None)


# --- Limitation des tentatives de connexion (anti force brute). ---
# En mémoire : par CLÉ (on appelle avec une clé "email:..." ET une clé "ip:...").
# Au-delà de MAX_ATTEMPTS échecs dans la fenêtre, la clé est verrouillée.
MAX_ATTEMPTS = 5
WINDOW_SECONDS = 300  # 5 minutes

_attempts: dict[str, dict] = {}


def is_locked(key: str) -> bool:
    rec = _attempts.get(key)
    if not rec:
        return False
    if time.time() > rec["until"]:
        _attempts.pop(key, None)
        return False
    return rec["count"] >= MAX_ATTEMPTS


def register_failure(key: str) -> None:
    now = time.time()
    # Nettoyage opportuniste : on jette les compteurs déjà expirés pour que le
    # dictionnaire ne gonfle pas indéfiniment (sinon une clé reste en mémoire
    # pour chaque e-mail/IP jamais revu). En production multi-instances, ce
    # compteur vivrait dans Redis (partagé + TTL), pas en mémoire de process.
    for stale in [k for k, r in _attempts.items() if now > r["until"]]:
        _attempts.pop(stale, None)
    rec = _attempts.get(key)
    if not rec or now > rec["until"]:
        rec = {"count": 0, "until": now + WINDOW_SECONDS}
    rec["count"] += 1
    _attempts[key] = rec


def reset_failures(key: str) -> None:
    _attempts.pop(key, None)


def attempts_left(key: str) -> int:
    rec = _attempts.get(key)
    if not rec or time.time() > rec["until"]:
        return MAX_ATTEMPTS
    return max(0, MAX_ATTEMPTS - rec["count"])
