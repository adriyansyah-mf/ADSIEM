# Installer image: python + ansible-core + the adsiem_installer package.
# Build context is the repo root (compose/ is needed by render). Pin the release with --build-arg ADSIEM_VERSION=<version>.
FROM python:3.12-slim
ARG ADSIEM_VERSION=dev
LABEL org.opencontainers.image.version=$ADSIEM_VERSION
ENV ADSIEM_VERSION=$ADSIEM_VERSION PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/installer
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client sshpass \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /installer
COPY installer/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY installer/adsiem_installer ./adsiem_installer
COPY installer/ansible ./ansible
# render.py reads COMPOSE_DIR = parents[2]/compose = /compose in this layout
COPY compose /compose
ENTRYPOINT ["python", "-m", "adsiem_installer.cli"]
