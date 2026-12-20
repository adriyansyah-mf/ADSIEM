# yaracheck: the agents' own YARA engine (agent/internal/yara) as a CLI, so
# rules validate here exactly as they compile on endpoints
# (app/services/yara_capability.py). Same module, same commit as the agents.
FROM golang:1.27-alpine AS yaracheck
WORKDIR /src/agent
COPY agent/go.mod agent/go.sum ./
COPY agent/internal/yara/ ./internal/yara/
COPY agent/cmd/yaracheck/ ./cmd/yaracheck/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/yaracheck ./cmd/yaracheck

FROM python:3.12-slim

WORKDIR /app
COPY --from=yaracheck /out/yaracheck /usr/local/bin/yaracheck

# Build context is the repo root (see Dockerfile.dockerignore) so the API can
# share the worker's Sigma and decoder engines instead of keeping copies.
COPY server-api/requirements.txt .
RUN pip install --no-cache-dir --retries 5 --timeout 120 -r requirements.txt

# Embedding model for semantic SOP search (app/services/embeddings.py), same
# one the worker indexes with; baked in so search works offline
# Same sources and fallback as worker/Dockerfile (worker/bake_embedding_model.py);
# never fails the build.
ARG EMBED_MODEL_URL=https://github.com/adriyansyah-mf/ADSIEM/releases/download/embedding-model-v1/fastembed-bge-small-en-v1.5.tar.gz
ARG EMBED_MODEL_SHA256=c4f901a9d5f159fd7b79c8fd091817b7eff5cf72fa0ef9f38da4f1058c2d8473
ARG HF_ENDPOINT=
ENV FASTEMBED_CACHE_PATH=/opt/fastembed
COPY worker/bake_embedding_model.py /tmp/
RUN python /tmp/bake_embedding_model.py /opt/fastembed; chmod -R a+rX /opt/fastembed

COPY worker/worker/__init__.py worker/worker/sigma_engine.py worker/worker/sigma_logsource.py worker/worker/decoder_engine.py worker/worker/agent_health.py worker/worker/knowledge_query.py worker/worker/knowledge_markdown.py worker/worker/malware_hashes.py worker/worker/web_domains.py worker/worker/ip_iocs.py worker/worker/ioc_whitelist.py worker/worker/vuln_priority.py worker/worker/exclusion_match.py worker/worker/case_assign.py ./worker/
COPY worker/worker/soar/__init__.py worker/worker/soar/graph.py worker/worker/soar/template.py worker/worker/soar/curl.py worker/worker/soar/case_outbox.py ./worker/soar/
COPY server-api/app/ ./app/
# Built-in YARA rule pack, synced into yara_rules at every start (services/yara_builtin.py)
COPY yara/builtin/ /app/yara_builtin/
# The AI investigator's built-in skills, synced into ai_skills at every start (services/ai_skills.py)
COPY skills/ /app/ai_skills/
# Community YARA pack (YARA-Forge, permissive and DRL licences; agent/cmd/yarapack)
COPY yara/community/ /app/yara_community/

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD python -c "import httpx; httpx.get('http://localhost:8000/health').raise_for_status()"

# /samples: the malware_samples volume (a new volume takes this owner)
RUN adduser --disabled-password --gecos "" appuser \
    && install -d -m 0750 -o appuser -g appuser /samples
USER appuser

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
