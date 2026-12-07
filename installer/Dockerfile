# Installer image: python + ansible-core + the adsiem_installer package.
# Build context is installer/. Pin the release with --build-arg ADSIEM_VERSION=<version>.
FROM python:3.12-slim
ARG ADSIEM_VERSION=dev
LABEL org.opencontainers.image.version=$ADSIEM_VERSION
ENV ADSIEM_VERSION=$ADSIEM_VERSION PYTHONDONTWRITEBYTECODE=1
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client sshpass \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /installer
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY adsiem_installer ./adsiem_installer
COPY ansible ./ansible
ENTRYPOINT ["python", "-m", "adsiem_installer.cli"]
