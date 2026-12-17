import io
import logging
import os
import secrets
import uuid
from pathlib import Path

import pyotp
import qrcode

from fastapi import FastAPI, Request, Response, UploadFile, HTTPException, Body, Cookie, Depends
from fastapi.openapi.utils import get_openapi
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.db import (
    check_database,
    find_user_by_email,
    search_users,
    create_user,
    get_auth_by_email,
    get_user_by_id,
    create_note,
    get_note,
    list_notes_by_owner,
    update_note,
    delete_note,
    get_password_hash,
    delete_account,
    create_message,
    list_messages,
    set_user_phone_enc,
    get_user_phone_enc,
    set_totp_secret,
    enable_totp,
    disable_totp,
    get_totp,
    add_backup_codes,
    get_unused_backup_codes,
    mark_backup_code_used,
)
from app import crypto
from app import security_log
from app.storage import UPLOAD_DIR, save_upload, UploadError
from app.auth import (
    hash_password,
    verify_password,
    burn_time,
    new_session,
    session_user_id,
    session_csrf,
    csrf_ok,
    end_session,
    is_locked,
    register_failure,
    reset_failures,
    MIN_PASSWORD_LENGTH,
    MAX_ATTEMPTS,
    SESSION_TTL,
)

SESSION_COOKIE = "hermes_session"

# Mode debug coupé par défaut : actif seulement si APP_ENV=development.
# En production, aucune trace technique n'est renvoyée à l'utilisateur.
APP_ENV = os.environ.get("APP_ENV", "production")
DEBUG = APP_ENV == "development"
# Cookie "Secure" : exigé en production (jamais envoyé en clair). En développement
# local sans HTTPS de confiance (APP_ENV=development), on le relâche pour pouvoir
# tester sur http://localhost. La valeur par défaut reste PRODUCTION → Secure actif.
COOKIE_SECURE = not DEBUG

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("hermes")

# « Fermé en cas de panne » (fail-closed) : en PRODUCTION, l'app REFUSE de démarrer
# dans un état non sûr plutôt que de tourner en mode dégradé « ouvert ». Une config
# de sécurité manquante (ici la clé de chiffrement AES-256-GCM du champ sensible)
# est traitée comme une panne : on s'arrête net, on ne sert aucune requête. Mieux
# vaut un service indisponible qu'un service qui tourne sans son chiffrement.
if APP_ENV == "production" and not os.environ.get("ENCRYPTION_KEY"):
    raise RuntimeError(
        "Démarrage refusé (fail-closed) : ENCRYPTION_KEY absente en production. "
        "L'app ne sert pas de requêtes sans le chiffrement du champ sensible."
    )

app = FastAPI(
    title="Hermes",
    version="1.0.0",
    description=(
        "Plateforme d'agents IA — API sécurisée (projet La Forteresse).\n\n"
        "Auth par **cookie de session** (`cookieAuth`), 2FA TOTP, notes possédées "
        "(contrôle de propriété), rôle admin vérifié côté serveur. "
        "Les codes de réponse et la sécurité de chaque route sont documentés ici : "
        "on peut tester l'API sans ouvrir le code."
    ),
    debug=DEBUG,
    # Les docs par défaut de FastAPI chargent Swagger-UI depuis un CDN
    # (cdn.jsdelivr.net), ce que notre CSP `script-src 'self'` bloque → page
    # blanche. On les désactive ici et on sert une page /docs faite maison qui
    # charge Swagger-UI depuis NOTRE origine (app/static/vendor/swagger).
    docs_url=None,
    redoc_url=None,
)


@app.exception_handler(Exception)
async def handle_unexpected(request: Request, exc: Exception):
    """Erreur générique : l'utilisateur voit un message neutre, jamais la trace.

    Le DÉTAIL (type d'erreur, message, pile d'appels) part dans les journaux du
    serveur via logger.exception(), avec un identifiant de requête pour pouvoir
    le retrouver. Côté client : un message neutre + le même identifiant.
    """
    request_id = uuid.uuid4().hex[:12]
    logger.exception("[%s] erreur non gérée sur %s %s", request_id, request.method, request.url.path)
    # Toute 500 laisse une trace dans le journal de sécurité (une erreur non gérée
    # peut trahir un fuzzing / une tentative d'injection).
    security_log.log_event(
        security_log.UNHANDLED_ERROR,
        ip=security_log.client_ip(request),
        path=request.url.path,
        request_id=request_id,
        detail=type(exc).__name__,
    )
    return JSONResponse(
        status_code=500,
        content={"error": "Une erreur interne est survenue.", "request_id": request_id},
    )

# Jinja2 échappe automatiquement les variables : {{ name }} sort en TEXTE.
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

# Fichiers du front (CSS/JS/HTML), servis EN MÊME ORIGINE que l'API.
# Même origine = les cookies de session partent tout seuls, la CSP et le CORS
# strict s'appliquent, et le JS est chargé depuis 'self' (conforme à script-src 'self').
STATIC_DIR = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# En-têtes de sécurité posés sur TOUTES les réponses.
# (HSTS est ajouté en amont par Caddy, pas ici, pour ne pas le dupliquer.)
SECURITY_HEADERS = {
    # CSP : par défaut tout vient de notre origine ; les SCRIPTS ne peuvent venir
    # que de 'self' (donc pas de <script> injecté ni inline, pas d'eval → anti-XSS) ;
    # styles inline tolérés (cosmétique, n'exécute aucun JS) ; aucun objet/plugin ;
    # base-uri et form-action verrouillés sur 'self' ; la page NE PEUT PAS être
    # mise en iframe (frame-ancestors 'none' → anti-clickjacking).
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    ),
    # Interdit au navigateur de "deviner" le type MIME (anti MIME sniffing).
    "X-Content-Type-Options": "nosniff",
    # Équivalent historique de frame-ancestors (vieux navigateurs).
    "X-Frame-Options": "DENY",
    # Ne divulgue pas l'URL courante dans l'en-tête Referer vers l'extérieur.
    "Referrer-Policy": "no-referrer",
    # Coupe les API puissantes que l'app n'utilise pas.
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), interest-cohort=()",
}


# La page /docs (Swagger-UI) a besoin d'exécuter son petit script d'INITIALISATION
# inline (SwaggerUIBundle({...})). On l'autorise UNIQUEMENT sur cette page de
# documentation — ce n'est pas l'app — via une CSP dédiée ; le reste du site garde
# `script-src 'self'` strict. Le gros du code (swagger-ui-bundle.js) reste servi
# depuis 'self'. frame-ancestors/base-uri/etc. restent verrouillés.
CSP_DOCS = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    """Pose les en-têtes de sécurité (CSP, nosniff, Referrer-Policy, Permissions-Policy…)
    sur chaque réponse, pour que l'app soit protégée même sans proxy devant."""
    response = await call_next(request)
    for name, value in SECURITY_HEADERS.items():
        response.headers[name] = value
    # Seule la page de documentation Swagger assouplit script-src (init inline).
    if request.url.path == "/docs":
        response.headers["Content-Security-Policy"] = CSP_DOCS
    return response


@app.get("/docs", include_in_schema=False)
def swagger_ui():
    """Swagger-UI servi depuis NOTRE origine (aucun CDN), compatible avec la CSP.

    Les fichiers swagger-ui-bundle.js / swagger-ui.css sont dans
    app/static/vendor/swagger/ et chargés en 'self'."""
    return get_swagger_ui_html(
        openapi_url="/openapi.json",
        title="Hermès — API (Swagger)",
        swagger_js_url="/static/vendor/swagger/swagger-ui-bundle.js",
        swagger_css_url="/static/vendor/swagger/swagger-ui.css",
    )


# ---------------------------------------------------------------------------
# Autorisation : le rôle est vérifié CÔTÉ SERVEUR, rechargé depuis la base.
# On ne fait jamais confiance à un rôle qui viendrait du client (cookie, header,
# champ JSON) : seul le rôle stocké en base fait foi. (Défini tôt pour servir de
# dépendance à toutes les routes qui suivent, /api/* comprises.)
# ---------------------------------------------------------------------------
def current_user(request: Request, hermes_session: str = Cookie(None)):
    """Résout l'utilisateur à partir de la session serveur, ou 401."""
    uid = session_user_id(hermes_session)
    if not uid:
        security_log.log_event(security_log.UNAUTHORIZED,
                               ip=security_log.client_ip(request), path=request.url.path)
        raise HTTPException(status_code=401, detail="non connecté")
    user = get_user_by_id(uid)  # relecture du rôle en base (source autoritaire)
    if not user:
        security_log.log_event(security_log.UNAUTHORIZED,
                               ip=security_log.client_ip(request), path=request.url.path)
        raise HTTPException(status_code=401, detail="non connecté")
    return user


def require_admin(request: Request, user: dict = Depends(current_user)):
    """Laisse passer seulement un rôle 'admin' (vérifié en base), sinon 403."""
    if user.get("role") != "admin":
        # Tentative d'élévation de privilège : trace dans le journal d'attaque.
        security_log.log_event(security_log.FORBIDDEN, ip=security_log.client_ip(request),
                               user_id=user.get("id"), path=request.url.path)
        raise HTTPException(status_code=403, detail="accès réservé aux administrateurs")
    security_log.log_event(security_log.ADMIN_ACCESS, ip=security_log.client_ip(request),
                           user_id=user.get("id"), path=request.url.path)
    return user


@app.get("/", response_class=HTMLResponse)
def home():
    """Sert l'interface web (SPA) de Hermes, en même origine que l'API."""
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/boom")
def boom():
    """Route de démonstration : déclenche une erreur serveur réelle.

    Le gestionnaire global la transforme en réponse NEUTRE côté client et
    journalise la pile d'appels côté serveur, AVEC un identifiant de requête.
    On NE met JAMAIS de secret (mot de passe, clé, jeton) dans un message
    d'erreur : une exception peut finir dans les journaux, un agrégateur de logs
    ou un ticket — le secret ne doit pas voyager avec.
    """
    raise RuntimeError("échec simulé d'une dépendance interne (démonstration d'erreur serveur)")


@app.get("/health")
def health():
    try:
        check_database()
        return {"status": "ok", "database": "up"}
    except Exception:
        # message générique : on ne révèle pas le détail de l'erreur
        return JSONResponse(status_code=503, content={"status": "error", "database": "down"})


@app.get("/greet", response_class=HTMLResponse)
def greet(request: Request, name: str = "anonyme"):
    """Affiche une donnée utilisateur (name) en TEXTE, pas en HTML.

    Le template greet.html écrit {{ name }}, auto-échappé par Jinja2. Essayez
    ?name=<img src=x onerror=alert(1)> : le texte s'affiche en toutes lettres,
    le navigateur ne crée aucune balise, aucun script ne s'exécute.
    """
    return templates.TemplateResponse(request, "greet.html", {"name": name})


@app.get("/api/users/lookup")
def users_lookup(email: str, caller: dict = Depends(current_user)):
    """Recherche un compte par e-mail via une requête paramétrée.

    Réservée aux utilisateurs CONNECTÉS : sans ce verrou, l'endpoint était un
    oracle d'énumération (found=true/false révèle l'existence d'un compte à
    n'importe qui). Essayez ?email=' OR '1'='1 : la chaîne est traitée comme un
    e-mail littéral, donc found=false. Aucune injection possible.
    """
    user = find_user_by_email(email)
    return {"found": user is not None, "user": user}


@app.get("/api/search")
def search(q: str, caller: dict = Depends(current_user)):
    """Recherche de comptes par nom (paramétrée). Réservée aux CONNECTÉS :
    la liste des membres n'est plus exposée sans authentification."""
    return {"query": q, "results": search_users(q)}


# ---------------------------------------------------------------------------
# Authentification : inscription / connexion / déconnexion.
# Le mot de passe est haché en Argon2id (lent + salé). Jamais stocké en clair,
# jamais journalisé, jamais renvoyé au client.
# ---------------------------------------------------------------------------
@app.post("/auth/register")
def register(email: str = Body(...), password: str = Body(...), display_name: str = Body(None)):
    # Politique : LONGUEUR minimale, pas de règles de composition.
    if len(password) < MIN_PASSWORD_LENGTH:
        raise HTTPException(
            status_code=400,
            detail=f"mot de passe trop court ({MIN_PASSWORD_LENGTH} caractères minimum)",
        )
    if find_user_by_email(email):
        raise HTTPException(status_code=409, detail="e-mail déjà utilisé")
    pwd_hash = hash_password(password)  # Argon2id, sel aléatoire inclus
    user = create_user(email, display_name or email.split("@")[0], pwd_hash)
    return {"registered": True, "user": user}  # on ne renvoie pas le hash


# Message UNIQUE : un e-mail inconnu et un mauvais mot de passe renvoient
# exactement la même erreur (pas d'indice sur l'existence du compte).
_LOGIN_ERROR = "identifiants invalides"


def _second_factor_ok(user_id: int, code: str | None) -> bool:
    """Vérifie le 2e facteur : code TOTP (tolérance ±30 s) OU un code de secours.

    Les codes de secours sont hachés en base (comme des mots de passe) et à usage
    unique : un code accepté est marqué 'used'.
    """
    if not code:
        return False
    row = get_totp(user_id)
    secret = row["totp_secret"] if row else None
    # 1) code TOTP de l'application d'authentification
    if secret and pyotp.TOTP(secret).verify(code, valid_window=1):
        return True
    # 2) sinon, un code de secours (haché, à usage unique)
    for row in get_unused_backup_codes(user_id):
        if verify_password(row["code_hash"], code):
            mark_backup_code_used(row["id"])
            return True
    return False


@app.post("/auth/login")
def login(request: Request, response: Response, email: str = Body(...),
          password: str = Body(...), code: str = Body(None)):
    # Limitation des tentatives : par compte ET par IP.
    client_ip = request.client.host if request.client else "unknown"
    keys = [f"email:{email}", f"ip:{client_ip}"]
    if any(is_locked(k) for k in keys):
        security_log.log_event(security_log.ACCOUNT_LOCKED, ip=client_ip, email=email,
                               path="/auth/login")
        raise HTTPException(
            status_code=429,
            detail=f"trop de tentatives (max {MAX_ATTEMPTS}) — réessayez plus tard",
        )

    account = get_auth_by_email(email)
    if account:
        ok = verify_password(account["password_hash"], password)
    else:
        burn_time(password)  # même temps de calcul que pour un vrai compte
        ok = False

    if not ok:
        for k in keys:
            register_failure(k)
        security_log.log_event(security_log.LOGIN_FAILURE, ip=client_ip, email=email,
                               path="/auth/login")
        raise HTTPException(status_code=401, detail=_LOGIN_ERROR)

    # 2e facteur : si la 2FA est activée, le mot de passe seul ne suffit pas.
    totp_row = get_totp(account["id"])
    if totp_row and totp_row["totp_enabled"] and not _second_factor_ok(account["id"], code):
        for k in keys:
            register_failure(k)
        security_log.log_event(security_log.TWO_FACTOR_FAILURE, ip=client_ip, email=email,
                               user_id=account["id"], path="/auth/login")
        raise HTTPException(status_code=401, detail="code à deux facteurs requis ou invalide")

    for k in keys:
        reset_failures(k)  # succès : on remet les compteurs à zéro
    token = new_session(account["id"])  # identifiant NEUF à chaque connexion
    security_log.log_event(security_log.LOGIN_SUCCESS, ip=client_ip, email=email,
                           user_id=account["id"], path="/auth/login")
    # Cookie de session DURCI :
    #   httponly  → inaccessible au JavaScript (le vol par XSS ne donne pas la session)
    #   secure    → envoyé seulement sur HTTPS (jamais en clair sur le réseau)
    #   samesite  → "lax" : pas envoyé sur les requêtes cross-site (anti-CSRF)
    #   max_age   → expiration côté cookie, en plus de l'expiration côté serveur
    #   path="/"  → limité à l'application
    response.set_cookie(
        SESSION_COOKIE,
        token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        max_age=SESSION_TTL,
        path="/",
    )
    return {"logged_in": True, "user": {k: account[k] for k in ("id", "email", "display_name")}}


@app.post("/auth/logout")
def logout(request: Request, response: Response, hermes_session: str = Cookie(None)):
    uid = session_user_id(hermes_session)
    end_session(hermes_session)
    response.delete_cookie(SESSION_COOKIE, path="/")
    security_log.log_event(security_log.LOGOUT, ip=security_log.client_ip(request),
                           user_id=uid, path="/auth/logout")
    return {"logged_out": True}


@app.get("/auth/csrf")
def get_csrf(hermes_session: str = Cookie(None)):
    """Donne au client le jeton anti-CSRF de SA session (synchronizer token).

    Lisible seulement par le propriétaire de la session (il faut le cookie). Le
    client le renvoie dans l'en-tête X-CSRF-Token sur chaque action qui modifie.
    """
    token = session_csrf(hermes_session)
    if not token:
        raise HTTPException(status_code=401, detail="non connecté")
    return {"csrf_token": token}


# Origines autorisées (contrôle de l'Origin, défense en profondeur).
# https://localhost : l'app est servie par Caddy en HTTPS devant FastAPI.
ALLOWED_ORIGINS = {
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "https://localhost",
    "https://127.0.0.1",
}

# CORS — liste blanche STRICTE.
# Le front est servi en même origine que l'API : aucune origine tierce n'est
# autorisée. On n'ouvre QUE nos propres origines, avec des valeurs EXACTES.
# Jamais allow_origins=["*"], jamais l'origine reflétée telle quelle, jamais "null".
# Conséquence : une requête navigateur depuis une autre origine ne reçoit AUCUN
# en-tête Access-Control-Allow-Origin → son JS ne peut pas lire nos réponses.
app.add_middleware(
    CORSMiddleware,
    allow_origins=sorted(ALLOWED_ORIGINS),   # origines exactes, pas de wildcard
    allow_credentials=True,                   # sûr car la liste est exacte (pas de "*")
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Content-Type", "X-CSRF-Token"],
)


def csrf_protect(request: Request, hermes_session: str = Cookie(None),
                 x_csrf_token: str = None):
    """À mettre sur toute requête qui MODIFIE. Vérifie :
      1) le jeton anti-CSRF (en-tête X-CSRF-Token == jeton de la session) ;
      2) l'Origin, si présent, fait partie des origines autorisées.
    Un site tiers ne connaît pas le jeton et ne peut pas forger la requête.
    """
    origin = request.headers.get("origin")
    if origin and origin not in ALLOWED_ORIGINS:
        security_log.log_event(security_log.CSRF_REJECTED, ip=security_log.client_ip(request),
                               path=request.url.path, detail="origin")
        raise HTTPException(status_code=403, detail="origine non autorisée")
    submitted = request.headers.get("x-csrf-token")
    if not csrf_ok(hermes_session, submitted):
        security_log.log_event(security_log.CSRF_REJECTED, ip=security_log.client_ip(request),
                               path=request.url.path, detail="token")
        raise HTTPException(status_code=403, detail="jeton CSRF manquant ou invalide")


@app.get("/auth/me")
def me(hermes_session: str = Cookie(None)):
    uid = session_user_id(hermes_session)
    if not uid:
        raise HTTPException(status_code=401, detail="non connecté")
    user = get_user_by_id(uid)
    # On expose aussi l'état 2FA (pas le secret) pour l'affichage côté front.
    totp = get_totp(uid)
    user["totp_enabled"] = bool(totp and totp["totp_enabled"])
    # Champ sensible : on n'expose JAMAIS le clair ici, seulement un masque.
    enc = get_user_phone_enc(uid)
    user["phone_masked"] = crypto.mask(crypto.decrypt(enc)) if enc else None
    return {"user": user}


@app.delete("/auth/me", dependencies=[Depends(csrf_protect)])
def delete_my_account(
    response: Response,
    user: dict = Depends(current_user),
    password: str = Body(..., embed=True),
    hermes_session: str = Cookie(None),
):
    """RGPD — droit à l'effacement : supprime le compte ET TOUTES ses données.

    « Effacer pour de vrai » : pas un drapeau « supprimé » qui garderait les
    données, mais un VRAI effacement en base (notes, codes de secours, messages,
    téléphone chiffré, secret 2FA, et la ligne du compte), en une transaction.

    Deux verrous, car l'action est destructrice et irréversible :
      - csrf_protect (jeton + Origin), comme toute requête qui modifie ;
      - RE-CONFIRMATION par mot de passe : on prouve à nouveau que c'est bien le
        propriétaire. Une session volée, seule, ne permet pas d'effacer le compte.
    """
    pwd_hash = get_password_hash(user["id"])
    if not pwd_hash or not verify_password(pwd_hash, password):
        raise HTTPException(status_code=403, detail="mot de passe incorrect")
    delete_account(user["id"])                 # efface TOUT, en une transaction
    end_session(hermes_session)                # la session ne vaut plus rien
    response.delete_cookie(SESSION_COOKIE, path="/")
    security_log.log_event(security_log.ACCOUNT_DELETED, user_id=user["id"],
                           path="/auth/me")
    return {"deleted": True}


@app.get("/confidentialite", response_class=HTMLResponse)
def privacy(request: Request):
    """Page de confidentialité (RGPD dès la conception) : données collectées,
    finalités, durée de conservation, minimisation et droit à l'effacement."""
    return templates.TemplateResponse(request, "confidentialite.html", {})


@app.get("/admin/users")
def admin_list_users(admin: dict = Depends(require_admin)):
    """Route réservée aux admins : liste des comptes. Protégée côté serveur."""
    return {"admin": admin["email"], "users": search_users("")}


# ---------------------------------------------------------------------------
# 2FA par TOTP (La double clé). Secret TOTP stocké côté serveur ; activation
# confirmée par un premier code ; codes de secours hachés, à usage unique.
# ---------------------------------------------------------------------------
@app.post("/auth/2fa/setup", dependencies=[Depends(csrf_protect)])
def totp_setup(user: dict = Depends(current_user)):
    """Démarre l'activation 2FA : génère un secret TOTP + des codes de secours.

    Renvoie l'URI otpauth:// (à transformer en QR code côté client) et les codes
    de secours EN CLAIR une seule fois. En base on ne garde que le HASH des codes.
    """
    secret = pyotp.random_base32()
    set_totp_secret(user["id"], secret)  # stocké côté serveur, pas encore activé
    uri = pyotp.TOTP(secret).provisioning_uri(name=user["email"], issuer_name="Hermes")

    # Codes de secours : tirés au hasard, hachés en Argon2id comme des mots de passe.
    backup_codes = [f"{secrets.randbelow(10**8):08d}" for _ in range(8)]
    add_backup_codes(user["id"], [hash_password(c) for c in backup_codes])

    return {
        "otpauth_uri": uri,          # → QR code dans l'app d'authentification
        "backup_codes": backup_codes,  # affichés UNE fois, jamais réaffichables
        "next": "confirmez avec un code de l'application pour activer",
    }


@app.get("/auth/2fa/qr.png")
def totp_qr(user: dict = Depends(current_user)):
    """Rend le QR code (PNG) du secret TOTP courant, pour le scanner dans l'app.

    Le PNG est servi en même origine (img-src 'self') : pas de bibliothèque JS
    côté client, pas de secret dans l'URL — le secret reste côté serveur.
    """
    row = get_totp(user["id"])
    secret = row["totp_secret"] if row else None
    if not secret:
        raise HTTPException(status_code=404, detail="aucun secret 2FA en cours (lancez l'activation)")
    uri = pyotp.TOTP(secret).provisioning_uri(name=user["email"], issuer_name="Hermes")
    buf = io.BytesIO()
    qrcode.make(uri).save(buf, format="PNG")
    buf.seek(0)
    return StreamingResponse(buf, media_type="image/png")


@app.post("/auth/2fa/confirm", dependencies=[Depends(csrf_protect)])
def totp_confirm(user: dict = Depends(current_user), code: str = Body(..., embed=True)):
    """Confirme l'activation : l'utilisateur prouve qu'il a scanné le QR."""
    row = get_totp(user["id"])
    secret = row["totp_secret"] if row else None
    if not secret or not pyotp.TOTP(secret).verify(code, valid_window=1):
        raise HTTPException(status_code=400, detail="code invalide")
    enable_totp(user["id"])
    return {"totp_enabled": True}


@app.post("/auth/2fa/disable", dependencies=[Depends(csrf_protect)])
def totp_disable(user: dict = Depends(current_user)):
    """Téléphone perdu (après connexion par code de secours) : on coupe la 2FA
    et on invalide les anciens codes, pour pouvoir ré-enrôler un nouveau secret.

    Désactiver la 2FA est une action qui MODIFIE la sécurité du compte → comme
    toute écriture, elle exige le jeton anti-CSRF (un site tiers ne peut pas la
    déclencher à l'insu d'un utilisateur connecté)."""
    disable_totp(user["id"])
    return {"totp_enabled": False}


# ---------------------------------------------------------------------------
# Ressources possédées : chaque note appartient à un utilisateur. Toute lecture
# ou modification VÉRIFIE LE PROPRIÉTAIRE : changer l'id dans l'URL ne donne rien.
# ---------------------------------------------------------------------------
def _load_owned_note(note_id: int, user: dict):
    """Charge une note ET vérifie qu'elle appartient à l'utilisateur, sinon 404.

    On renvoie 404 (pas 403) pour ne même pas confirmer que l'id existe chez
    quelqu'un d'autre : l'id d'autrui est traité comme inexistant.
    """
    note = get_note(note_id)
    # >>> LA LIGNE QUI VÉRIFIE LE PROPRIÉTAIRE <<<
    if not note or note["owner_id"] != user["id"]:
        raise HTTPException(status_code=404, detail="note introuvable")
    return note


@app.post("/notes", dependencies=[Depends(csrf_protect)])
def create_my_note(user: dict = Depends(current_user),
                   title: str = Body(...), body: str = Body("")):
    # Action qui MODIFIE → protégée par csrf_protect (jeton + Origin).
    # Anti mass-assignment : on ne prend QUE title et body du client.
    # owner_id vient de la session serveur, jamais d'un champ envoyé par le client.
    note = create_note(user["id"], title, body)
    return {"note": note}


@app.get("/notes")
def list_my_notes(user: dict = Depends(current_user)):
    """Liste UNIQUEMENT les notes de l'utilisateur connecté (filtré côté base)."""
    return {"notes": list_notes_by_owner(user["id"])}


@app.get("/notes/{note_id}")
def read_my_note(note_id: int, user: dict = Depends(current_user)):
    # GET = lecture seule : ne modifie RIEN (pas besoin de jeton, et surtout
    # aucune action destructive accessible en GET).
    return {"note": _load_owned_note(note_id, user)}


@app.put("/notes/{note_id}", dependencies=[Depends(csrf_protect)])
def update_my_note(note_id: int, user: dict = Depends(current_user),
                   title: str = Body(...), body: str = Body("")):
    # Action qui MODIFIE → protégée par csrf_protect.
    _load_owned_note(note_id, user)          # vérifie la propriété avant d'écrire
    # Seuls title et body sont modifiables (ni id, ni owner_id).
    return {"note": update_note(note_id, title, body)}


@app.delete("/notes/{note_id}", dependencies=[Depends(csrf_protect)])
def delete_my_note(note_id: int, user: dict = Depends(current_user)):
    # Suppression (brique « ressource à soi » : CRUD complet). Protégée CSRF,
    # et la PROPRIÉTÉ est vérifiée avant de supprimer : l'id d'autrui → 404.
    _load_owned_note(note_id, user)
    delete_note(note_id)
    return {"deleted": True, "id": note_id}


# ---------------------------------------------------------------------------
# Texte PARTAGÉ (mur public) : un utilisateur écrit, les AUTRES lisent.
# Lecture réservée aux utilisateurs connectés ; l'écriture est protégée CSRF.
# La sortie est renvoyée en JSON (le front l'affiche en TEXTE, jamais en HTML).
# ---------------------------------------------------------------------------
@app.get("/messages")
def get_messages(user: dict = Depends(current_user)):
    return {"messages": list_messages()}


@app.post("/messages", dependencies=[Depends(csrf_protect)])
def post_message(user: dict = Depends(current_user), body: str = Body(..., embed=True)):
    body = (body or "").strip()
    if not body:
        raise HTTPException(status_code=400, detail="message vide")
    if len(body) > 500:
        raise HTTPException(status_code=400, detail="message trop long (500 caractères max)")
    return {"message": create_message(user["id"], body)}


# ---------------------------------------------------------------------------
# Champ SENSIBLE chiffré au repos (AES-256-GCM) : le numéro de téléphone.
# En base on ne stocke QUE le chiffré (phone_enc). L'app le déchiffre pour son
# propriétaire ; /auth/me n'expose qu'une version MASQUÉE.
# ---------------------------------------------------------------------------
@app.get("/auth/profile")
def get_profile(user: dict = Depends(current_user)):
    """Renvoie au PROPRIÉTAIRE son téléphone déchiffré (preuve du round-trip)."""
    enc = get_user_phone_enc(user["id"])
    phone = crypto.decrypt(enc) if enc else None
    return {"phone": phone, "phone_set": enc is not None}


@app.put("/auth/profile", dependencies=[Depends(csrf_protect)])
def update_profile(user: dict = Depends(current_user), phone: str = Body(..., embed=True)):
    """Chiffre le téléphone (AES-256-GCM) AVANT de l'écrire en base."""
    phone = (phone or "").strip()
    if not phone:
        set_user_phone_enc(user["id"], None)   # champ vidé
        return {"phone": None, "phone_masked": None}
    if len(phone) > 32:
        raise HTTPException(status_code=400, detail="numéro trop long")
    set_user_phone_enc(user["id"], crypto.encrypt(phone))  # chiffré avant écriture
    return {"phone_masked": crypto.mask(phone)}


@app.post("/upload")
async def upload(request: Request, file: UploadFile, user: dict = Depends(current_user)):
    """Upload verrouillé : AUTHENTIFIÉ, liste blanche, contenu vérifié, renommage, taille max.

    Réservé aux utilisateurs connectés (plus d'upload anonyme) ; la taille est
    aussi plafonnée EN AMONT par Caddy (request_body max_size), pour couper la
    connexion avant même de bufferiser un gros fichier. Un script renommé en .jpg
    est refusé : on reconnaît le fichier à son CONTENU (magic bytes), pas à son
    nom. Un .svg (XML) est refusé aussi.
    """
    content = await file.read()
    try:
        saved = save_upload(file.filename or "", content)
    except UploadError as e:
        # Fichier piégé refusé (type/contenu/taille) : signal d'attaque.
        security_log.log_event(security_log.UPLOAD_REJECTED, ip=security_log.client_ip(request),
                               user_id=user.get("id"), path="/upload", detail=str(e))
        raise HTTPException(status_code=400, detail=str(e))
    return {"accepted": True, **saved, "url": f"/files/{saved['id']}"}


@app.get("/files/{file_id}")
def get_file(file_id: str):
    """Sert un fichier téléversé EN PIÈCE JOINTE (jamais exécuté/affiché).

    Content-Disposition: attachment force le téléchargement ; X-Content-Type-Options:
    nosniff (ajouté par le middleware) empêche le navigateur de deviner le type.
    Le nom est validé pour rester dans le dossier de stockage.
    """
    target = (UPLOAD_DIR / file_id).resolve()
    if target.parent != UPLOAD_DIR.resolve() or not target.is_file():
        raise HTTPException(status_code=404, detail="introuvable")
    return FileResponse(
        target,
        headers={"Content-Disposition": f'attachment; filename="{file_id}"'},
    )


# ---------------------------------------------------------------------------
# Documentation OpenAPI / Swagger (/docs, /openapi.json).
#
# FastAPI ne documente par défaut que le code 200 (et 422 pour la validation).
# On enrichit le schéma SANS toucher aux routes : on déclare le schéma de
# sécurité "cookieAuth" (cookie de session), on marque les routes protégées,
# et on documente les codes d'erreur réels (400/401/403/404/409/429) pour que
# le Swagger reflète le vrai comportement — testable sans ouvrir le code.
# ---------------------------------------------------------------------------

# Codes de réponse à documenter en plus du 200, par (méthode, chemin).
_EXTRA_RESPONSES = {
    ("get", "/health"): {503: "base de données indisponible"},
    ("get", "/api/users/lookup"): {401: "non connecté"},
    ("get", "/api/search"): {401: "non connecté"},
    ("post", "/auth/register"): {400: "mot de passe trop court (12 car. min.)",
                                 409: "e-mail déjà utilisé"},
    ("post", "/auth/login"): {401: "identifiants invalides, ou code 2FA requis/invalide",
                              429: "trop de tentatives (limitation)"},
    ("get", "/auth/csrf"): {401: "non connecté"},
    ("get", "/auth/me"): {401: "non connecté"},
    ("delete", "/auth/me"): {401: "non connecté",
                             403: "jeton CSRF manquant/invalide, ou mot de passe incorrect"},
    ("get", "/admin/users"): {401: "non connecté",
                              403: "accès réservé aux administrateurs"},
    ("post", "/auth/2fa/setup"): {401: "non connecté",
                                  403: "jeton CSRF manquant/invalide ou origine refusée"},
    ("get", "/auth/2fa/qr.png"): {401: "non connecté",
                                  404: "aucun secret 2FA en cours"},
    ("post", "/auth/2fa/confirm"): {400: "code invalide", 401: "non connecté",
                                    403: "jeton CSRF manquant/invalide"},
    ("post", "/auth/2fa/disable"): {401: "non connecté",
                                    403: "jeton CSRF manquant/invalide"},
    ("post", "/notes"): {401: "non connecté",
                         403: "jeton CSRF manquant/invalide ou origine refusée"},
    ("get", "/notes"): {401: "non connecté"},
    ("get", "/notes/{note_id}"): {401: "non connecté",
                                  404: "note introuvable, ou pas à vous"},
    ("put", "/notes/{note_id}"): {401: "non connecté",
                                  403: "jeton CSRF manquant/invalide",
                                  404: "note introuvable, ou pas à vous"},
    ("delete", "/notes/{note_id}"): {401: "non connecté",
                                     403: "jeton CSRF manquant/invalide",
                                     404: "note introuvable, ou pas à vous"},
    ("get", "/messages"): {401: "non connecté"},
    ("post", "/messages"): {400: "message vide ou trop long",
                            401: "non connecté",
                            403: "jeton CSRF manquant/invalide"},
    ("get", "/auth/profile"): {401: "non connecté"},
    ("put", "/auth/profile"): {400: "numéro invalide",
                               401: "non connecté",
                               403: "jeton CSRF manquant/invalide"},
    ("post", "/upload"): {400: "fichier refusé (type, contenu ou taille)",
                          401: "non connecté"},
    ("get", "/files/{file_id}"): {404: "introuvable"},
}

# Routes qui exigent un cookie de session (→ security: cookieAuth).
_PROTECTED = {
    ("get", "/api/users/lookup"), ("get", "/api/search"),
    ("get", "/auth/csrf"), ("post", "/auth/logout"), ("get", "/auth/me"),
    ("delete", "/auth/me"),
    ("get", "/admin/users"),
    ("post", "/upload"),
    ("post", "/auth/2fa/setup"), ("get", "/auth/2fa/qr.png"),
    ("post", "/auth/2fa/confirm"), ("post", "/auth/2fa/disable"),
    ("post", "/notes"), ("get", "/notes"),
    ("get", "/notes/{note_id}"), ("put", "/notes/{note_id}"),
    ("delete", "/notes/{note_id}"),
    ("get", "/messages"), ("post", "/messages"),
    ("get", "/auth/profile"), ("put", "/auth/profile"),
}


def custom_openapi():
    if app.openapi_schema:
        return app.openapi_schema
    schema = get_openapi(
        title=app.title, version=app.version,
        description=app.description, routes=app.routes,
    )
    # Schéma de sécurité : cookie de session opaque (HttpOnly, posé à la connexion).
    schema.setdefault("components", {}).setdefault("securitySchemes", {})["cookieAuth"] = {
        "type": "apiKey", "in": "cookie", "name": SESSION_COOKIE,
        "description": "Cookie de session HttpOnly posé par POST /auth/login.",
    }
    for (meth, path), codes in _EXTRA_RESPONSES.items():
        op = schema["paths"].get(path, {}).get(meth)
        if op is not None:
            responses = op.setdefault("responses", {})
            for code, desc in codes.items():
                responses.setdefault(str(code), {"description": desc})
    for (meth, path) in _PROTECTED:
        op = schema["paths"].get(path, {}).get(meth)
        if op is not None:
            op["security"] = [{"cookieAuth": []}]
    app.openapi_schema = schema
    return schema


app.openapi = custom_openapi
