#!/bin/bash
# EC2 user data: runs once, on the instance's first boot.
# Installs Docker and starts the API container from the CI-built image.
# The Groq key is NOT here: the app reads it from SSM Parameter Store at run
# time, using the instance role (threathunt-ec2-role).
set -euxo pipefail
dnf install -y docker
systemctl enable --now docker
docker run -d --name threathunt --restart unless-stopped \
  -p 8000:8000 \
  -e TH_SECRETS_BACKEND=ssm \
  -e TH_GROQ_SECRET_ID=/threathunt-gpt/prod/groq-api-key \
  -e AWS_DEFAULT_REGION=us-east-2 \
  ghcr.io/lillianting0318/threathunt-gpt:latest
