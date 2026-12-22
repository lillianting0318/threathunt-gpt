#!/bin/bash
# EC2 user data: runs once, on the instance's first boot.
# Installs Docker, pulls the API-keys JSON from SSM, starts the API container
# from the CI-built image.
#
# Nothing sensitive is written to the AMI, the image, or the environment
# string: the Groq key stays in SSM and is read by the app at runtime; the
# API keys are hashes (SHA-256) and are mounted as a read-only file. Both
# fetches use the instance role (threathunt-ec2-role).
set -euxo pipefail

REGION=us-east-2
SSM_GROQ_PARAM=/threathunt-gpt/prod/groq-api-key
SSM_APIKEYS_PARAM=/threathunt-gpt/prod/api-keys
HOST_KEYS_PATH=/etc/threathunt/api_keys.json
CONTAINER_KEYS_PATH=/run/secrets/api_keys.json

dnf install -y docker
systemctl enable --now docker

# Fetch the hashed API keys from SSM. Fails loudly if the parameter is
# missing or IAM can't decrypt — better than booting with auth DISABLED.
mkdir -p "$(dirname "$HOST_KEYS_PATH")"
aws ssm get-parameter \
  --name "$SSM_APIKEYS_PARAM" \
  --with-decryption \
  --region "$REGION" \
  --query Parameter.Value \
  --output text > "$HOST_KEYS_PATH"

# The container runs as non-root appuser (see Dockerfile). The file contains
# hashes only — 644 lets any UID in the container read it via the bind mount.
chmod 644 "$HOST_KEYS_PATH"

docker run -d --name threathunt --restart unless-stopped \
  -p 8000:8000 \
  -v "$HOST_KEYS_PATH:$CONTAINER_KEYS_PATH:ro" \
  -e TH_SECRETS_BACKEND=ssm \
  -e TH_GROQ_SECRET_ID="$SSM_GROQ_PARAM" \
  -e TH_API_KEYS_PATH="$CONTAINER_KEYS_PATH" \
  -e TH_REQUIRE_AUTH=true \
  -e AWS_DEFAULT_REGION="$REGION" \
  ghcr.io/lillianting0318/threathunt-gpt:latest
