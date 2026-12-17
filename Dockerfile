FROM python:3.15-slim
WORKDIR /code
COPY requirement.txt .
RUN pip install --no-cache-dir -r requirement.txt
COPY app/ ./app/
EXPOSE 8000
# --proxy-headers / --forwarded-allow-ips : derrière Caddy, Uvicorn lit l'IP
# cliente réelle (X-Forwarded-For) au lieu de l'IP du proxy — sinon la limitation
# de connexion par IP verrouillerait tout le monde sous la même IP (celle de Caddy).
# L'app n'est jointe que par Caddy (réseau interne + port loopback) → on fait
# confiance aux en-têtes transmis.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", \
     "--proxy-headers", "--forwarded-allow-ips", "*"]