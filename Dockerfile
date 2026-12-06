# Injectra: prompt injection testing workbench
# Build:  docker build -t injectra .
# Run:    docker run --rm -p 127.0.0.1:8787:8787 -v injectra-data:/data injectra
FROM python:3.12-slim

LABEL org.opencontainers.image.title="Injectra" \
      org.opencontainers.image.description="Prompt injection testing workbench for chatbots and AI agents" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/iyadalkhatib98/injectra"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    INJECTRA_IN_DOCKER=1 \
    INJECTRA_HOST=0.0.0.0 \
    INJECTRA_PORT=8787 \
    INJECTRA_NO_BROWSER=1 \
    INJECTRA_ALLOW_REMOTE_UI=1 \
    INJECTRA_DATA_DIR=/data

# No third-party dependencies: the app only uses the Python standard library.
RUN useradd --create-home --uid 10001 injectra \
 && mkdir -p /data && chown injectra:injectra /data

WORKDIR /app
COPY --chown=injectra:injectra app.py mock_target.py payloads.json ./
COPY --chown=injectra:injectra static/ ./static/
COPY --chown=injectra:injectra fonts/ ./fonts/

USER injectra
VOLUME ["/data"]
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('INJECTRA_PORT','8787'), timeout=4)" || exit 1

CMD ["python", "app.py"]
