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
LOG_GROUP=/threathunt/api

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
  --log-driver=awslogs \
  --log-opt awslogs-region="$REGION" \
  --log-opt awslogs-group="$LOG_GROUP" \
  --log-opt awslogs-create-group=true \
  --log-opt awslogs-stream=threathunt \
  ghcr.io/lillianting0318/threathunt-gpt:latest

# Default docker driver is json-file, which keeps stderr on the instance's
# disk and never leaves. awslogs ships every stderr line (including auth.py
# audit JSON) to CloudWatch Logs group $LOG_GROUP, stream "threathunt".
# awslogs-create-group=true lets the first boot create the group; the IAM
# role has logs:CreateLogGroup scoped to this exact ARN.
