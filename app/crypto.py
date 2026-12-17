"""Chiffrement AES-256-GCM pour les champs SENSIBLES stockés en base (au repos).

À distinguer du HACHAGE (mots de passe, sens unique) : ici on veut pouvoir
RELIRE la donnée (un téléphone, un IBAN), donc on CHIFFRE — réversible, mais
seulement avec la clé.

Principes (cf. cours J4 « Chiffrer avec AES-256-GCM, au repos ») :
- La clé est HORS DU CODE : lue depuis l'environnement (`ENCRYPTION_KEY`),
  jamais écrite dans la base ni dans le dépôt.
- Un IV (nonce) NEUF à chaque chiffrement : 12 octets tirés au hasard, jamais
  réutilisés avec la même clé. Il est stocké à côté du chiffré.
- GCM ajoute une ÉTIQUETTE D'INTÉGRITÉ : une donnée modifiée en base est rejetée.
- ROTATION : on stocke la VERSION de la clé devant le chiffré. La version la plus
  récente chiffre ; les anciennes déchiffrent encore.

Format stocké (puis encodé base64) :  [1 octet version] · [12 octets IV] · [chiffré+tag]
"""
import base64
import binascii
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Aide affichée quand ENCRYPTION_KEY est absente ou mal formée : la commande
# exacte pour en générer une valide (jamais de valeur d'exemple à recopier).
_KEY_HINT = (
    "Générez-en une VRAIE avec : "
    "python3 -c \"import os,base64;print('1:'+base64.b64encode(os.urandom(32)).decode())\""
)


def _load_keys() -> dict[int, bytes]:
    """Charge les clés depuis l'environnement.

    ENCRYPTION_KEY = "1:<base64 de 32 octets>"  (plusieurs versions possibles,
    séparées par des virgules : "1:...,2:...") — la plus haute chiffre.
    """
    raw = os.environ.get("ENCRYPTION_KEY", "").strip()
    keys: dict[int, bytes] = {}
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        version, b64 = part.split(":", 1) if ":" in part else ("1", part)
        # Validation EXPLICITE avec un message clair (et SANS traceback) : une
        # clé mal formée ne doit pas planter au démarrage sur une pile d'appels
        # cryptique qui divulgue la structure interne.
        try:
            key = base64.b64decode(b64, validate=True)
        except (binascii.Error, ValueError):
            raise RuntimeError(
                f"ENCRYPTION_KEY invalide : « {b64} » n'est pas du base64. {_KEY_HINT}"
            ) from None
        if len(key) != 32:
            raise RuntimeError(
                f"ENCRYPTION_KEY invalide : clé de {len(key)} octets, 32 attendus (AES-256). {_KEY_HINT}"
            )
        try:
            keys[int(version)] = key
        except ValueError:
            raise RuntimeError(
                f"ENCRYPTION_KEY invalide : la version « {version} » doit être un entier. {_KEY_HINT}"
            ) from None
    return keys


_KEYS = _load_keys()
_CURRENT = max(_KEYS) if _KEYS else None


def encrypt(plaintext: str) -> str:
    """Chiffre une chaîne et renvoie un jeton base64 (version · iv · chiffré+tag)."""
    if _CURRENT is None:
        raise RuntimeError("ENCRYPTION_KEY manquante : impossible de chiffrer le champ sensible")
    iv = os.urandom(12)  # IV NEUF à chaque chiffrement (jamais réutilisé)
    ciphertext = AESGCM(_KEYS[_CURRENT]).encrypt(iv, plaintext.encode("utf-8"), None)
    blob = bytes([_CURRENT]) + iv + ciphertext  # version · iv · chiffré
    return base64.b64encode(blob).decode("ascii")


def decrypt(token: str) -> str:
    """Déchiffre un jeton produit par encrypt(). Lève si la donnée a été altérée."""
    blob = base64.b64decode(token)
    version, iv, ciphertext = blob[0], blob[1:13], blob[13:]
    key = _KEYS.get(version)
    if key is None:
        raise RuntimeError(f"clé de chiffrement version {version} introuvable")
    return AESGCM(key).decrypt(iv, ciphertext, None).decode("utf-8")


def mask(plaintext: str) -> str:
    """Version masquée, sûre à afficher partout (ne révèle pas la donnée en clair)."""
    digits = "".join(c for c in plaintext if c.isdigit())
    return "•••• •• " + digits[-2:] if len(digits) >= 2 else "••••"
