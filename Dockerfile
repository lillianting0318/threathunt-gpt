# syntax=docker/dockerfile:1
#
# ThreatHunt-GPT REST API (api.py).
#
#   docker build -t threathunt-gpt .
#   docker run -p 8000:8000 -e GROQ_API_KEY=... threathunt-gpt
#
# The Groq key is passed in at run time and never stored in the image.
# Everything else the service needs (Python packages, the embedding model,
# the MITRE-enriched FAISS index) is built into the image, so the container
# starts in seconds and needs no network except for the Groq call.
#
# To run the Streamlit UI from the same image instead:
#   docker run -p 8501:8501 threathunt-gpt \
#     streamlit run app.py --server.port=8501 --server.address=0.0.0.0

FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Non-root user, created first so the model and index caches below belong to it.
RUN useradd --create-home appuser
WORKDIR /app
RUN chown appuser /app

# CPU-only torch, before anything that depends on it. The default PyPI build
# bundles ~3 GB of CUDA libraries this service never uses.
# Keep the version in step with scripts/lock-deps.sh and ci.yml.
RUN pip install torch==2.15.0 --index-url https://download.pytorch.org/whl/cpu

# Every other package pinned (scripts/lock-deps.sh). Its own layer, so code
# changes do not reinstall dependencies.
COPY requirements.lock .
RUN pip install -r requirements.lock

USER appuser
ENV HF_HOME=/home/appuser/.cache/huggingface

# Download the embedding model at build time, not on every container start.
# Before COPY . . so a code change does not download it again.
RUN python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('all-MiniLM-L6-v2')"

# App code + the committed FAISS index and MITRE data (.dockerignore keeps
# out secrets, tests and local caches).
COPY --chown=appuser:appuser . .

# Build the MITRE-enriched index cache now, so the first request is fast.
RUN python -c "from rag_engine import RAGEngine; RAGEngine()"

EXPOSE 8000

# Docker marks the container unhealthy if /health stops answering.
# start-period covers the RAGEngine load at startup.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"

CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000"]
