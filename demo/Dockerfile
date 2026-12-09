# PQ-sjekk DEMO – samme app som produksjon + simulerte enheter på 127.0.10.x.
# Bygges og startes med: docker compose -f docker-compose.demo.yml up -d --build
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data
WORKDIR /srv
COPY requirements.txt .
# Valgfri CA for pip bak TLS-inspiserende proxy (issue #13). Verifisering skrus aldri av.
#   BUILD_CA_FILE=/sti/til/proxy-ca.pem docker compose build
#   docker build --secret id=ca,src=/sti/til/proxy-ca.pem .
# Uten fil er secret-en tom eller mangler, og pip bruker vanlige CA-er.
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi \
 && pip install --no-cache-dir -r requirements.txt \
 && useradd -r -u 10001 -d /srv pq && mkdir -p /data && chown pq /data
COPY app ./app
COPY demo ./demo
USER pq
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/healthz')" || exit 1
CMD ["sh", "/srv/demo/entrypoint.sh"]
