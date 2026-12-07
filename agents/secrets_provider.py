"""
agents/secrets_provider.py — resolve the Groq API key from a configurable backend.

TH_SECRETS_BACKEND selects where the key comes from:
  env             (default)  →  GROQ_API_KEY env var
  ssm                        →  AWS SSM Parameter Store SecureString at TH_GROQ_SECRET_ID
  secretsmanager             →  AWS Secrets Manager secret at TH_GROQ_SECRET_ID

The resolved key is cached in-process after the first successful fetch so a
long-lived container sees one SSM/SM call per start, not one per request.

Fetch failure does NOT fall back to the env var: a prod container that cannot
reach its secret store should error loudly, not silently serve an empty key
and return 500s on every LLM call.
"""

from __future__ import annotations

import os
from typing import Callable, Dict, Optional


class SecretsBackendError(RuntimeError):
    """Configured backend is set but the lookup failed (missing env var,
    missing SSM parameter, IAM denial, boto3 not installed, …)."""


_cached_key: Optional[str] = None


def _read_env() -> str:
    key = os.environ.get("GROQ_API_KEY", "")
    if not key:
        raise SecretsBackendError(
            "GROQ_API_KEY is not set. Export it or add GROQ_API_KEY=gsk_... "
            "to .env in the project root (free key: https://console.groq.com)."
        )
    return key


def _read_ssm() -> str:
    param_name = os.environ.get("TH_GROQ_SECRET_ID", "")
    if not param_name:
        raise SecretsBackendError(
            "TH_SECRETS_BACKEND=ssm but TH_GROQ_SECRET_ID is unset — "
            "set it to the SSM parameter name, e.g. /threathunt-gpt/prod/groq-api-key."
        )
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError as e:
        raise SecretsBackendError(
            "boto3 is required for TH_SECRETS_BACKEND=ssm but is not installed."
        ) from e

    client = boto3.client("ssm")
    try:
        resp = client.get_parameter(Name=param_name, WithDecryption=True)
    except (BotoCoreError, ClientError) as e:
        # ParameterNotFound and AccessDeniedException both surface here; the
        # exception's own message says which, so we don't re-classify.
        raise SecretsBackendError(f"SSM lookup failed for {param_name}: {e}") from e

    value = resp.get("Parameter", {}).get("Value", "")
    if not value:
        raise SecretsBackendError(f"SSM parameter {param_name} is empty")
    return value


def _read_secretsmanager() -> str:
    secret_id = os.environ.get("TH_GROQ_SECRET_ID", "")
    if not secret_id:
        raise SecretsBackendError(
            "TH_SECRETS_BACKEND=secretsmanager but TH_GROQ_SECRET_ID is unset — "
            "set it to the secret name or ARN."
        )
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError as e:
        raise SecretsBackendError(
            "boto3 is required for TH_SECRETS_BACKEND=secretsmanager but is not installed."
        ) from e

    client = boto3.client("secretsmanager")
    try:
        resp = client.get_secret_value(SecretId=secret_id)
    except (BotoCoreError, ClientError) as e:
        raise SecretsBackendError(
            f"Secrets Manager lookup failed for {secret_id}: {e}"
        ) from e

    value = resp.get("SecretString", "")
    if not value:
        raise SecretsBackendError(
            f"Secrets Manager secret {secret_id} has no SecretString"
        )
    return value


_BACKENDS: Dict[str, Callable[[], str]] = {
    "env": _read_env,
    "ssm": _read_ssm,
    "secretsmanager": _read_secretsmanager,
}


def get_groq_api_key() -> str:
    """Return the Groq API key from the configured backend, cached after first hit."""
    global _cached_key
    if _cached_key is not None:
        return _cached_key

    backend = os.environ.get("TH_SECRETS_BACKEND", "env").lower()
    reader = _BACKENDS.get(backend)
    if reader is None:
        raise SecretsBackendError(
            f"Unknown TH_SECRETS_BACKEND={backend!r}; expected one of {sorted(_BACKENDS)}"
        )
    _cached_key = reader()
    return _cached_key


def _reset_cache_for_tests() -> None:
    """Testing-only hook. Production code must not call this."""
    global _cached_key
    _cached_key = None
