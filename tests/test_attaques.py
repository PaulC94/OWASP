"""Tests d'attaque automatisés contre Hermes.

Chaque test envoie une VRAIE charge d'attaque et vérifie qu'elle échoue de façon
PROPRE — c'est-à-dire que la défense a produit un résultat SAIN précis, pas juste
que l'endpoint « n'a pas planté ». Pour le prouver, chaque attaque est doublée
d'un CONTRÔLE POSITIF : une entrée bénigne qui, elle, doit réussir. Si la défense
était cassée (ou absente), l'assertion sur le résultat sain échouerait — le test
passerait au rouge, pas au vert.

Deux des endpoints visés (/api/users/lookup et /upload) sont désormais RÉSERVÉS
AUX UTILISATEURS CONNECTÉS (verrou anti-énumération et anti-upload anonyme). On
prouve donc les défenses DEPUIS une session valide : taper la porte fermée ne
donnerait qu'un 401 et ne testerait rien. La fixture `auth_client` inscrit puis
connecte un compte de test et partage son cookie de session.

Lancer :  BASE_URL=http://127.0.0.1:8000 pytest -q tests/
"""
import base64
import os

import httpx
import pytest

BASE_URL = os.environ.get("BASE_URL", "http://127.0.0.1:8000")

# Compte de test dédié aux attaques. Mot de passe >= 12 caractères (politique de
# l'app). L'inscription est idempotente : réussie au premier run, « déjà utilisé »
# ensuite — les deux cas sont acceptés.
TEST_EMAIL = "attack-suite@hermes.local"
TEST_PASSWORD = "attack-suite-pw-123"

# PNG 1x1 valide (pour les contrôles positifs d'upload).
VALID_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR4nGNgAAAAAgABc3UBGAAAAABJRU5ErkJggg=="
)


@pytest.fixture(scope="module")
def auth_client():
    """Client HTTP authentifié : inscrit (si besoin) puis connecte le compte de test.

    httpx mémorise le cookie de session posé par /auth/login, donc toutes les
    requêtes suivantes du client partent AUTHENTIFIÉES.
    """
    with httpx.Client(base_url=BASE_URL, timeout=10) as c:
        # Inscription idempotente : 200 (créé) ou 409 (déjà là) sont tous deux OK.
        r = c.post("/auth/register", json={"email": TEST_EMAIL, "password": TEST_PASSWORD})
        assert r.status_code in (200, 409), f"register inattendu: {r.status_code} {r.text}"
        # Connexion : pose le cookie `hermes_session` dans le jar du client.
        r = c.post("/auth/login", json={"email": TEST_EMAIL, "password": TEST_PASSWORD})
        assert r.status_code == 200, f"login échoué: {r.status_code} {r.text}"
        yield c


def test_injection_sql_donne_un_resultat_sain(auth_client):
    """SQLi : la charge est traitée comme une donnée, pas comme du code SQL."""
    c = auth_client
    attaque = c.get("/api/users/lookup", params={"email": "' OR '1'='1"})
    # Attaque échouée = résultat SAIN et précis, pas une erreur ni un dump :
    assert attaque.status_code == 200          # pas de 500 : l'app n'a pas cassé
    body = attaque.json()
    assert body["found"] is False              # la charge ne matche AUCUN compte
    assert body["user"] is None                # aucune donnée renvoyée

    # Contrôle positif : le compte de test EST trouvé -> l'endpoint marche vraiment,
    # donc le "found: false" ci-dessus vient bien de la défense, pas d'une panne.
    ok = c.get("/api/users/lookup", params={"email": TEST_EMAIL})
    assert ok.json()["found"] is True


def test_xss_ressort_echappee(auth_client):
    """XSS : la charge ressort ÉCHAPPÉE, le navigateur ne crée aucune balise."""
    payload = "<img src=x onerror=alert(1)>"
    c = auth_client
    r = c.get("/greet", params={"name": payload})
    assert r.status_code == 200
    # Attaque échouée = la charge BRUTE n'apparaît pas dans le HTML...
    assert payload not in r.text
    # ...et on la retrouve sous forme échappée (sortie en texte) :
    assert "&lt;img src=x onerror=alert(1)&gt;" in r.text

    # Contrôle positif : un nom normal s'affiche bien (l'endpoint rend la donnée).
    ok = c.get("/greet", params={"name": "Alice"})
    assert "Alice" in ok.text


def test_upload_interdit_est_refuse(auth_client):
    """Upload : un script renommé en .jpg est refusé (contenu vérifié)."""
    script_php = b"<?php system($_GET['c']); ?>"
    c = auth_client
    attaque = c.post(
        "/upload",
        files={"file": ("shell.jpg", script_php, "image/jpeg")},
    )
    # Attaque échouée = refus explicite (400), pas un 200 "silencieux".
    assert attaque.status_code == 400
    assert "accepted" not in attaque.text

    # Contrôle positif : un VRAI png est accepté -> l'upload fonctionne,
    # donc le refus ci-dessus est bien un choix de la défense.
    ok = c.post("/upload", files={"file": ("photo.png", VALID_PNG, "image/png")})
    assert ok.status_code == 200
    assert ok.json()["accepted"] is True
