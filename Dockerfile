FROM ghcr.io/astral-sh/uv:0.12.7 AS uv

FROM python:3.12-slim AS source

LABEL org.opencontainers.image.title="Streaming Tech AWS MCP" \
      org.opencontainers.image.source="https://github.com/Streaming-Tech/aws-mcp"

COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /app

COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project

COPY LICENSE.md admin_server.py healthcheck.py server.py ./
COPY src ./src
RUN chmod -R a+rX LICENSE.md admin_server.py healthcheck.py server.py src

FROM source AS test
COPY tests ./tests
RUN uv sync --locked --no-install-project \
    && chmod -R a+rX tests /app/.venv
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RUFF_CACHE_DIR=/tmp/ruff-cache
USER 1000:1000
RUN /app/.venv/bin/ruff format --check . \
    && /app/.venv/bin/ruff check . \
    && /app/.venv/bin/pytest -q -o cache_dir=/tmp/pytest-cache

FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="Streaming Tech AWS MCP" \
      org.opencontainers.image.source="https://github.com/Streaming-Tech/aws-mcp"

WORKDIR /app
COPY --from=source /app/.venv /app/.venv
COPY --from=source /app/LICENSE.md /app/admin_server.py /app/healthcheck.py /app/server.py ./
COPY --from=source /app/src ./src
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AWS_MCP_PORT=8000
# An empty named volume mounted here takes this ownership and mode.
RUN install -d -o 1000 -g 1000 -m 0700 /data
USER 1000:1000
RUN /app/.venv/bin/python -c "import admin_server, server"
EXPOSE 8000 8001
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/.venv/bin/python", "/app/healthcheck.py"]
CMD ["/app/.venv/bin/python", "/app/server.py"]
