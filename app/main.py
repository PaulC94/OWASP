from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from app.db import check_database

app = FastAPI(title="Hermes")

@app.get("/", response_class=HTMLResponse)
def home():
    return """<!doctype html>
<html lang="fr">
  <head><meta charset="utf-8"><title>Hermes</title></head>
  <body style="font-family:system-ui;background:#0f172a;color:#e2e8f0;text-align:center;padding:4rem">
    <h1>🪽 Hermes</h1>
    <p>Plateforme d'agents IA — forteresse en construction.</p>
    <p><a href="/health" style="color:#38bdf8">/health</a></p>
  </body>
</html>"""

@app.get("/health")
def health():
    try:
        check_database()
        return {"status": "ok", "database": "up"}
    except Exception:
        # message générique : on ne révèle pas le détail de l'erreur
        return JSONResponse(status_code=503, content={"status": "error", "database": "down"})