# syntax=docker/dockerfile:1
# ---- build stage: turn the project and its dependencies into wheels ------------------------
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY spoor ./spoor
RUN pip install --no-cache-dir --upgrade pip \
 && pip wheel --no-cache-dir --wheel-dir /wheels .

# ---- runtime stage: no compilers, no source tree, non-root ---------------------------------
FROM python:3.12-slim
LABEL org.opencontainers.image.title="Spoor" \
      org.opencontainers.image.description="Self-hosted adversary simulator for homelab threat hunting" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/arhodges20/Spoor"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SPOOR_DATA_DIR=/data \
    SPOOR_PORT=8000

RUN useradd --system --uid 10001 --user-group --home-dir /data --shell /usr/sbin/nologin spoor \
 && mkdir -p /data && chown spoor:spoor /data && chmod 700 /data

COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index /wheels/* && rm -rf /wheels

USER spoor
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('SPOOR_PORT', '8000'), timeout=4)" || exit 1

CMD ["python", "-m", "spoor.main"]
