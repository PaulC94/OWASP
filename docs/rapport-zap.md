# Rapport ZAP (trié) — Hermès

> Quêtes « ZAP sur votre app » (scan) + « Le rapport ZAP trié » (analyse).

## Comment le scan tourne
Le **DAST** (test de l'app EN MARCHE, vue de l'extérieur) est exécuté par le job
**`dast-zap`** du pipeline (`.github/workflows/securite.yml`), à chaque push :

1. la stack démarre (`db` + `app` sur `127.0.0.1:8000`, sans Caddy en CI) ;
2. **OWASP ZAP baseline** sonde l'app (spider passif + règles passives) ;
3. le résultat est filtré par le fichier de tri **`.zap/rules.tsv`** ;
4. le rapport HTML/MD est publié en **artifact** du job.

Pour le lancer en local contre la stack :
```bash
docker compose up -d db app
docker run --rm --network host -v "$PWD/.zap:/zap/wrk:rw" \
  zaproxy/zap-stable zap-baseline.py \
  -t http://127.0.0.1:8000 -c rules.tsv -r rapport-zap.html
```

## Le tri (pourquoi « trié » et pas juste « lancé »)
Une baseline ZAP remonte surtout des alertes d'en-têtes. Les lancer ne suffit pas :
il faut **décider** pour chacune. La politique est figée dans `.zap/rules.tsv` :

| Alerte ZAP | Décision | Justification |
|---|---|---|
| Content-Security-Policy (10038) | **FAIL** | L'app envoie toujours une CSP stricte (anti-XSS). Sa disparition = régression bloquante. |
| X-Content-Type-Options nosniff (10021) | **FAIL** | Posé par le middleware ; ne doit jamais disparaître. |
| Strict-Transport-Security / HSTS (10035) | IGNORE | Posé par **Caddy** en prod ; absent quand ZAP tape l'app en direct sans le proxy TLS → attendu en CI. |
| X-Frame-Options (10020) | WARN | Anti-clickjacking déjà couvert par `CSP frame-ancestors 'none'` (équivalent moderne). |
| Application Error Disclosure (90022) | WARN | Vérifié : l'app renvoie une **500 neutre** (message générique + `request_id`), jamais de trace. |
| Server header leak (10037) | WARN | Cosmétique ; à durcir côté Caddy. |
| Cache-Control (10015) | WARN | API non cacheable ; acceptable. |
| Timestamp / Modern Web App (10096 / 10109) | IGNORE | Faux positifs / informatif. |

## Lecture
- **Aucune alerte de niveau High attendue** : injections, XSS et uploads sont couverts
  côté code (requêtes paramétrées, échappement Jinja, CSP, contrôle du contenu des uploads)
  et testés par `tests/test_attaques.py`.
- Les alertes restantes sont des **en-têtes** : soit déjà posés (et mis en `FAIL` pour
  détecter une régression), soit ajoutés par Caddy (donc absents du scan CI « nu »),
  soit des réglages optionnels classés `WARN`.
- **Le rapport vivant** (liste réelle des alertes du dernier scan) est l'artifact
  `zap_scan` du job `dast-zap` ; ce document fige la **méthode de tri** et la décision
  par classe d'alerte.
