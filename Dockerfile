# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir .


FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    CALLGATE_DB=/data/callgate.db \
    CALLGATE_CONFIG=/app/callgate.yaml

RUN groupadd --gid 10001 callgate \
    && useradd --uid 10001 --gid callgate --home-dir /app --shell /usr/sbin/nologin --create-home callgate \
    && mkdir -p /data /app \
    && chown -R callgate:callgate /data /app

COPY --from=builder /opt/venv /opt/venv
COPY --chown=callgate:callgate callgate.yaml /app/callgate.yaml

WORKDIR /app
USER callgate

EXPOSE 8082

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8082/health', timeout=3)"

CMD ["callgate", "serve", "--config", "/app/callgate.yaml", "--host", "0.0.0.0", "--port", "8082"]
