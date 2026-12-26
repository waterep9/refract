# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    REFRACT_DB=/data/refract.db \
    REFRACT_WORKERS=1 \
    REFRACT_WORKER_THREADS=2

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 refract \
    && mkdir -p /data \
    && chown -R refract:refract /data

USER refract
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"

CMD ["refract", "--db", "/data/refract.db", "serve", "--host", "0.0.0.0", "--port", "8080"]
