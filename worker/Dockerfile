# yaracheck: the agents' own YARA engine (agent/internal/yara) as a CLI, the same build as in
# server-api/Dockerfile, so YARA rules from Central Intel compile here exactly as on endpoints
# (worker/cip_content.py). The agent source is the named build context "agent"
# (additional_contexts in docker-compose.yml; scripts/build-bundle.sh passes it too).
FROM golang:1.27-alpine AS yaracheck
WORKDIR /src/agent
COPY --from=agent go.mod go.sum ./
COPY --from=agent internal/yara/ ./internal/yara/
COPY --from=agent cmd/yaracheck/ ./cmd/yaracheck/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/yaracheck ./cmd/yaracheck

FROM python:3.12-slim

WORKDIR /app
COPY --from=yaracheck /out/yaracheck /usr/local/bin/yaracheck

COPY requirements.txt .
RUN pip install --no-cache-dir --retries 5 --timeout 120 -r requirements.txt

# RAG embedding model (worker/rag.py), baked in so retrieval works offline and
# survives container recreation. Sources and fallbacks: bake_embedding_model.py.
# Never fails the build.
ARG EMBED_MODEL_URL=https://github.com/adriyansyah-mf/ADSIEM/releases/download/embedding-model-v1/fastembed-bge-small-en-v1.5.tar.gz
ARG EMBED_MODEL_SHA256=c4f901a9d5f159fd7b79c8fd091817b7eff5cf72fa0ef9f38da4f1058c2d8473
ARG HF_ENDPOINT=
ENV FASTEMBED_CACHE_PATH=/opt/fastembed
COPY bake_embedding_model.py /tmp/
RUN python /tmp/bake_embedding_model.py /opt/fastembed; chmod -R a+rX /opt/fastembed

COPY worker/ ./worker/

EXPOSE 8001

HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8001/health')"

CMD ["python", "-m", "worker.main"]
