FROM ghcr.io/astral-sh/uv:0.12.7 AS uv

FROM python:3.12-slim AS source

LABEL org.opencontainers.image.title="Streaming Tech AWS MCP" \
      org.opencontainers.image.source="https://github.com/Streaming-Tech/aws-mcp"

COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /app

COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project

COPY LICENSE.md server.py ./
COPY src ./src
RUN chmod -R a+rX LICENSE.md server.py src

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
COPY --from=source /app/LICENSE.md /app/server.py ./
COPY --from=source /app/src ./src
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000
USER 1000:1000
RUN /app/.venv/bin/python -c "import server"
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/.venv/bin/python", "-c", "import os; from urllib.request import urlopen; urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8000\")}/health', timeout=3).close()"]
CMD ["/app/.venv/bin/python", "/app/server.py"]
