"""Journal de sécurité (et d'attaque) — Rempart « Les Tours de Guet ».

Objectif : « toute attaque laisse une trace ». On tient un journal DÉDIÉ,
séparé des logs applicatifs, où chaque événement de sécurité est écrit en une
ligne JSON (facile à filtrer / ingérer par un SIEM) :

  - événements d'authentification (connexion réussie/échouée, 2FA),
  - signaux d'attaque (verrouillage anti-force-brute, rejet CSRF, 401/403,
    upload refusé, erreur serveur non gérée),
  - actions sensibles (accès admin, suppression de compte).

RGPD / minimisation : on ne journalise JAMAIS le mot de passe ni le corps des
requêtes. L'e-mail est PSEUDONYMISÉ (haché, tronqué) : on peut corréler les
tentatives sur un même compte sans stocker l'adresse en clair dans le journal.

Deux sorties :
  - le logger "hermes.security" (stdout, repris par Docker / journald) ;
  - un fichier append-only logs/security.log (hors git), pour l'analyse après coup.

Un sous-ensemble d'événements est marqué `attack=True` : c'est le « journal
d'attaque » (les signaux hostiles), extractible du journal de sécurité global.
"""
import hashlib
import json
import logging
import os
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

# --- Catalogue des événements. `attack=True` => signal hostile (journal d'attaque). ---
LOGIN_SUCCESS = "login_success"
LOGIN_FAILURE = "login_failure"          # attack
TWO_FACTOR_FAILURE = "2fa_failure"       # attack
ACCOUNT_LOCKED = "account_locked"        # attack (force brute)
UNAUTHORIZED = "unauthorized"            # attack (401 : accès sans session)
FORBIDDEN = "forbidden"                  # attack (403 : élévation de privilège tentée)
CSRF_REJECTED = "csrf_rejected"          # attack
UPLOAD_REJECTED = "upload_rejected"      # attack
UNHANDLED_ERROR = "unhandled_error"      # attack (une 500 peut trahir un fuzzing)
ADMIN_ACCESS = "admin_access"
ACCOUNT_DELETED = "account_deleted"
LOGOUT = "logout"

_ATTACK_EVENTS = {
    LOGIN_FAILURE, TWO_FACTOR_FAILURE, ACCOUNT_LOCKED, UNAUTHORIZED,
    FORBIDDEN, CSRF_REJECTED, UPLOAD_REJECTED, UNHANDLED_ERROR,
}

_logger = logging.getLogger("hermes.security")
_logger.setLevel(logging.INFO)
_logger.propagate = False  # journal séparé : ne pollue pas les logs applicatifs

if not _logger.handlers:
    _fmt = logging.Formatter("%(message)s")  # on écrit déjà du JSON complet
    _stream = logging.StreamHandler()
    _stream.setFormatter(_fmt)
    _logger.addHandler(_stream)
    # Fichier append-only (rotation pour ne pas gonfler sans fin). Best-effort :
    # si le dossier n'est pas accessible (FS en lecture seule), on reste sur stdout.
    try:
        log_dir = Path(os.environ.get("HERMES_LOG_DIR", "logs"))
        log_dir.mkdir(parents=True, exist_ok=True)
        _file = RotatingFileHandler(
            log_dir / "security.log", maxBytes=1_000_000, backupCount=5, encoding="utf-8"
        )
        _file.setFormatter(_fmt)
        _logger.addHandler(_file)
    except OSError:
        pass


def pseudonymize(value: str | None) -> str | None:
    """Haché tronqué : corréler sans stocker la donnée en clair (RGPD)."""
    if not value:
        return None
    return "h:" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def log_event(event: str, *, ip: str | None = None, email: str | None = None,
              user_id: int | None = None, path: str | None = None,
              request_id: str | None = None, detail: str | None = None) -> None:
    """Écrit une ligne JSON dans le journal de sécurité.

    Ne lève jamais : journaliser ne doit pas pouvoir casser une requête.
    """
    try:
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
            "event": event,
            "attack": event in _ATTACK_EVENTS,
            "ip": ip,
            "email": pseudonymize(email),
            "user_id": user_id,
            "path": path,
            "request_id": request_id,
            "detail": detail,
        }
        _logger.info(json.dumps({k: v for k, v in record.items() if v is not None},
                                ensure_ascii=False))
    except Exception:  # pragma: no cover - la journalisation ne doit rien casser
        pass


def client_ip(request) -> str:
    """IP cliente réelle (Uvicorn lit X-Forwarded-For via --proxy-headers)."""
    try:
        return request.client.host if request.client else "unknown"
    except Exception:
        return "unknown"
