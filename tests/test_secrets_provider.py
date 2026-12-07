"""
tests/test_secrets_provider.py — Groq key resolution across backends.

boto3 is mocked at the sys.modules level; we trust the AWS SDK itself and
only verify our wiring: backend selection, parameter name, decryption flag,
in-process caching, and the explicit no-fallback-to-env rule.
"""
import sys
import types

import pytest

from agents.secrets_provider import get_groq_api_key, SecretsBackendError


# ---------------------------------------------------------------------------
# env backend (local dev / CI default)
# ---------------------------------------------------------------------------

def test_env_backend_returns_env_var(monkeypatch):
    monkeypatch.setenv("TH_SECRETS_BACKEND", "env")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test123")
    assert get_groq_api_key() == "gsk_test123"


def test_env_backend_is_default(monkeypatch):
    monkeypatch.delenv("TH_SECRETS_BACKEND", raising=False)
    monkeypatch.setenv("GROQ_API_KEY", "gsk_default_backend")
    assert get_groq_api_key() == "gsk_default_backend"


def test_env_backend_raises_when_env_var_missing(monkeypatch):
    monkeypatch.setenv("TH_SECRETS_BACKEND", "env")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    with pytest.raises(SecretsBackendError, match="GROQ_API_KEY is not set"):
        get_groq_api_key()


def test_unknown_backend_raises(monkeypatch):
    monkeypatch.setenv("TH_SECRETS_BACKEND", "vault")
    with pytest.raises(SecretsBackendError, match="Unknown TH_SECRETS_BACKEND"):
        get_groq_api_key()


# ---------------------------------------------------------------------------
# SSM backend — boto3 and botocore.exceptions stubbed via sys.modules
# ---------------------------------------------------------------------------

class _FakeSSMClient:
    def __init__(self, response=None, exc=None):
        self._response = response
        self._exc = exc
        self.calls = []

    def get_parameter(self, Name, WithDecryption):
        self.calls.append({"Name": Name, "WithDecryption": WithDecryption})
        if self._exc is not None:
            raise self._exc
        return self._response


def _install_fake_boto3(monkeypatch, response=None, exc_factory=None):
    """Return (client, ClientError) where ClientError is the fake exception
    class the provider's `except` clause will catch. If exc_factory is given,
    it is called with the ClientError class to build the exception raised by
    get_parameter()."""
    fake_botocore = types.ModuleType("botocore")
    fake_exc = types.ModuleType("botocore.exceptions")
    BotoCoreError = type("BotoCoreError", (Exception,), {})
    ClientError = type("ClientError", (Exception,), {})
    fake_exc.BotoCoreError = BotoCoreError
    fake_exc.ClientError = ClientError
    fake_botocore.exceptions = fake_exc
    monkeypatch.setitem(sys.modules, "botocore", fake_botocore)
    monkeypatch.setitem(sys.modules, "botocore.exceptions", fake_exc)

    exc = exc_factory(ClientError) if exc_factory else None
    client = _FakeSSMClient(response=response, exc=exc)

    fake_boto3 = types.ModuleType("boto3")
    fake_boto3.client = lambda service_name: client
    monkeypatch.setitem(sys.modules, "boto3", fake_boto3)

    return client, ClientError


def test_ssm_backend_requests_decryption_and_returns_value(monkeypatch):
    monkeypatch.setenv("TH_SECRETS_BACKEND", "ssm")
    monkeypatch.setenv("TH_GROQ_SECRET_ID", "/threathunt-gpt/prod/groq-api-key")

    client, _ = _install_fake_boto3(
        monkeypatch, response={"Parameter": {"Value": "gsk_from_ssm"}}
    )

    assert get_groq_api_key() == "gsk_from_ssm"
    # SecureString parameters MUST be fetched with WithDecryption=True;
    # otherwise SSM returns the ciphertext, which would be silently wrong.
    assert client.calls == [
        {"Name": "/threathunt-gpt/prod/groq-api-key", "WithDecryption": True},
    ]


def test_ssm_backend_without_secret_id_raises(monkeypatch):
    monkeypatch.setenv("TH_SECRETS_BACKEND", "ssm")
    monkeypatch.delenv("TH_GROQ_SECRET_ID", raising=False)
    with pytest.raises(SecretsBackendError, match="TH_GROQ_SECRET_ID is unset"):
        get_groq_api_key()


def test_ssm_backend_does_not_fall_back_to_env(monkeypatch):
    """If SSM is configured but the fetch fails (e.g. IAM denied), we must
    error loudly — NOT silently fall back to GROQ_API_KEY. A mis-wired prod
    container served by env-var fallback is worse than a hard failure."""
    monkeypatch.setenv("TH_SECRETS_BACKEND", "ssm")
    monkeypatch.setenv("TH_GROQ_SECRET_ID", "/does/not/matter")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_env_should_not_win")

    _install_fake_boto3(
        monkeypatch,
        exc_factory=lambda ClientError: ClientError("AccessDeniedException"),
    )

    with pytest.raises(SecretsBackendError, match="SSM lookup failed"):
        get_groq_api_key()


def test_ssm_backend_empty_value_raises(monkeypatch):
    monkeypatch.setenv("TH_SECRETS_BACKEND", "ssm")
    monkeypatch.setenv("TH_GROQ_SECRET_ID", "/empty")
    _install_fake_boto3(monkeypatch, response={"Parameter": {"Value": ""}})
    with pytest.raises(SecretsBackendError, match="is empty"):
        get_groq_api_key()


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------

def test_cache_avoids_second_fetch(monkeypatch):
    monkeypatch.setenv("TH_SECRETS_BACKEND", "ssm")
    monkeypatch.setenv("TH_GROQ_SECRET_ID", "/x")
    client, _ = _install_fake_boto3(
        monkeypatch, response={"Parameter": {"Value": "gsk_cached"}}
    )

    assert get_groq_api_key() == "gsk_cached"
    assert get_groq_api_key() == "gsk_cached"
    assert len(client.calls) == 1, "second call should hit the in-process cache"
