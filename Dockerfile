# ThreatLens: one container serving the API and the built UI.
# Works on Hugging Face Spaces (port 7860), Cloud Run, Render, Fly (they set $PORT).

FROM node:22-slim AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    THREATLENS_DATA=/app/.data FASTEMBED_CACHE_PATH=/app/.cache/fastembed \
    LLM_PROVIDER=offline PORT=7860
WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
# The base image's pip has published advisories (pip-audit, 2026-12): upgrade it before using it.
RUN pip install --no-cache-dir --upgrade pip \
 && pip install --no-cache-dir -r backend/requirements.txt
COPY backend/ backend/
COPY data/ data/
COPY --from=ui /ui/dist frontend/dist
# Bake the embedding model into the image so start-up needs no download.
RUN python -c "from fastembed import TextEmbedding; TextEmbedding('BAAI/bge-small-en-v1.5', cache_dir='/app/.cache/fastembed')" \
 && useradd -m -u 1000 app && mkdir -p /app/.data && chown -R app /app
USER app
WORKDIR /app/backend
EXPOSE 7860
# Secrets (GROQ_API_KEY etc.) come from the platform's secret settings, never from the image.
# uvicorn's proxy-header mode is left off: the app reads X-Forwarded-For itself (TRUST_PROXY), taking the hop the proxy added.
# Open live-dashboard streams would otherwise hold a deploy's shutdown until the platform kills the process.
CMD ["sh", "-c", "uvicorn threatlens.api:app --host 0.0.0.0 --port ${PORT} --timeout-graceful-shutdown 5 --no-server-header"]
