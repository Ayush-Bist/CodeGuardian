# One image, many services: CG_SERVICE selects orchestrator | <agent> | <x>-mcp.
FROM python:3.11-slim AS base

ARG GITLEAKS_VERSION=8.21.2
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    CG_DATA_DIR=/data \
    CG_WORKSPACE_DIR=/workspace \
    CG_KNOWLEDGE_DIR=/app/knowledge \
    CG_ALLOW_LOCAL_REPOS=false \
    CG_SERVICE=orchestrator

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates curl \
 && curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks \
 && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install ".[azure,analysis]" semgrep

COPY knowledge ./knowledge

RUN useradd --create-home --uid 10001 codeguardian \
 && mkdir -p /data /workspace && chown -R codeguardian /data /workspace
USER codeguardian

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import socket,os;socket.create_connection(('127.0.0.1',int(os.environ.get('PORT','8000'))),2)" || exit 1
CMD ["sh", "-c", "codeguardian serve ${CG_SERVICE} --port ${PORT:-8000}"]
