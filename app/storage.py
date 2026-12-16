"""Upload verrouillé : on n'accepte que ce qu'on attend, on vérifie le CONTENU
(pas l'extension), on renomme, on limite la taille, et on stocke HORS du dossier
public. Les fichiers sont ensuite servis en pièce jointe, avec nosniff.
"""
import secrets
from pathlib import Path

# Dossier de stockage : hors de tout chemin servi en statique (pas public).
UPLOAD_DIR = Path("/data/uploads")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

MAX_SIZE = 2 * 1024 * 1024  # 2 Mo

# Liste BLANCHE : type attendu -> (signature de contenu "magic bytes", extension imposée).
# On reconnaît le fichier à son contenu réel, jamais à son nom.
ALLOWED = {
    "image/jpeg": (b"\xff\xd8\xff", ".jpg"),
    "image/png": (b"\x89PNG\r\n\x1a\n", ".png"),
}


class UploadError(Exception):
    """Refus d'upload, avec un message lisible."""


def _detect(content: bytes):
    """Retourne (type, extension) d'après le CONTENU, ou None si inconnu."""
    for mime, (magic, ext) in ALLOWED.items():
        if content.startswith(magic):
            return mime, ext
    return None


def save_upload(filename: str, content: bytes) -> dict:
    # 1) taille maximale
    if len(content) == 0:
        raise UploadError("fichier vide")
    if len(content) > MAX_SIZE:
        raise UploadError("fichier trop volumineux (max 2 Mo)")

    # 2) vérification du CONTENU (magic bytes), pas de l'extension ni du nom.
    #    Un script PHP renommé .jpg n'a pas la signature d'une image -> refusé.
    #    Un .svg est du XML (pas de magic bytes image) -> refusé.
    detected = _detect(content)
    if detected is None:
        raise UploadError("type refusé : le contenu n'est pas une image JPEG ou PNG")
    mime, ext = detected

    # 3) renommage : nom aléatoire + extension imposée par le type détecté.
    #    Le nom d'origine (potentiellement piégé) est jeté.
    file_id = secrets.token_hex(16) + ext
    (UPLOAD_DIR / file_id).write_bytes(content)
    return {"id": file_id, "type": mime, "size": len(content)}
