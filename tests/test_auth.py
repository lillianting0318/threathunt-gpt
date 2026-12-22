"""
tests/test_auth.py — API-key auth: hashing, store loading, dependency
semantics, audit log hygiene. No real routes under test here; test_api.py
covers how the dependency plugs into the production endpoints.
"""

import hashlib
import json

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

import auth
from auth import (
    KeyStore,
    configure,
    hash_key,
    require_scope,
    reset_for_tests,
)


@pytest.fixture(autouse=True)
def _reset_auth():
    reset_for_tests()
    yield
    reset_for_tests()


# ---------------------------------------------------------------------------
# hash_key / KeyStore
# ---------------------------------------------------------------------------

def test_hash_key_is_sha256_prefixed():
    h = hash_key("abc")
    assert h.startswith("sha256:")
    assert h.endswith(hashlib.sha256(b"abc").hexdigest())


def test_hash_key_deterministic_and_distinct():
    assert hash_key("same") == hash_key("same")
    assert hash_key("one") != hash_key("two")


def test_keystore_verify_hit_and_miss():
    ks = KeyStore({hash_key("real-key"): {"name": "n", "scopes": ["foo"]}})
    assert ks.verify("real-key") == {"name": "n", "scopes": ["foo"]}
    assert ks.verify("fake-key") is None


def test_keystore_load_from_path(tmp_path):
    p = tmp_path / "k.json"
    p.write_text(json.dumps({
        "keys": [
            {"name": "a", "hash": hash_key("K1"), "scopes": ["x"], "created_at": "2026-12-20"},
            {"name": "b", "hash": hash_key("K2"), "scopes": ["*"], "created_at": "2026-12-20"},
        ]
    }))
    ks = KeyStore.load_from_path(p)
    assert len(ks) == 2
    assert ks.verify("K1")["name"] == "a"
    assert ks.verify("K2")["scopes"] == ["*"]


def test_keystore_rejects_plaintext_hash(tmp_path):
    p = tmp_path / "k.json"
    p.write_text(json.dumps({
        "keys": [{"name": "a", "hash": "plaintext", "scopes": []}]
    }))
    with pytest.raises(ValueError, match="malformed hash"):
        KeyStore.load_from_path(p)


# ---------------------------------------------------------------------------
# configure() — the dev vs prod guardrails
# ---------------------------------------------------------------------------

def test_disabled_when_no_path_and_not_required():
    configure(path=None, require=False)
    assert auth._auth_enabled is False


def test_require_auth_without_path_raises():
    with pytest.raises(RuntimeError, match="TH_REQUIRE_AUTH"):
        configure(path=None, require=True)


def test_require_auth_with_missing_file_raises(tmp_path):
    with pytest.raises(RuntimeError, match="keys file missing"):
        configure(path=str(tmp_path / "nope.json"), require=True)


def test_enabled_when_file_exists(tmp_path):
    p = tmp_path / "k.json"
    p.write_text(json.dumps({"keys": [
        {"name": "x", "hash": hash_key("K"), "scopes": ["*"], "created_at": "2026-12-20"},
    ]}))
    configure(path=str(p), require=False)
    assert auth._auth_enabled is True


# ---------------------------------------------------------------------------
# require_scope() via a minimal FastAPI app
# ---------------------------------------------------------------------------

def _build_app(scope: str) -> FastAPI:
    app = FastAPI()

    @app.get("/x")
    def _x(identity: dict = Depends(require_scope(scope))):
        return {"as": identity["name"]}

    return app


def _configured_client(tmp_path, *, scope: str, key_scopes) -> TestClient:
    kf = tmp_path / "k.json"
    kf.write_text(json.dumps({
        "keys": [{
            "name":       "test",
            "hash":       hash_key("THE_KEY"),
            "scopes":     list(key_scopes),
            "created_at": "2026-12-20",
        }]
    }))
    configure(path=str(kf), require=False)
    return TestClient(_build_app(scope))


def test_disabled_auth_lets_anonymous_through(tmp_path):
    configure(path=None, require=False)
    r = TestClient(_build_app("hunt.run")).get("/x")
    assert r.status_code == 200
    assert r.json() == {"as": None}


def test_missing_header_returns_401_with_www_authenticate(tmp_path):
    c = _configured_client(tmp_path, scope="hunt.run", key_scopes=["hunt.run"])
    r = c.get("/x")
    assert r.status_code == 401
    assert "www-authenticate" in {k.lower() for k in r.headers}


def test_invalid_key_returns_401(tmp_path):
    c = _configured_client(tmp_path, scope="hunt.run", key_scopes=["hunt.run"])
    r = c.get("/x", headers={"X-API-Key": "WRONG"})
    assert r.status_code == 401


def test_insufficient_scope_returns_403(tmp_path):
    c = _configured_client(tmp_path, scope="hunt.run", key_scopes=["groups.resolve"])
    r = c.get("/x", headers={"X-API-Key": "THE_KEY"})
    assert r.status_code == 403
    assert "hunt.run" in r.json()["detail"]


def test_wildcard_scope_allows_any_tool(tmp_path):
    c = _configured_client(tmp_path, scope="hunt.run", key_scopes=["*"])
    r = c.get("/x", headers={"X-API-Key": "THE_KEY"})
    assert r.status_code == 200


def test_exact_scope_allows_match(tmp_path):
    c = _configured_client(tmp_path, scope="hunt.run", key_scopes=["hunt.run"])
    r = c.get("/x", headers={"X-API-Key": "THE_KEY"})
    assert r.status_code == 200
    assert r.json() == {"as": "test"}


# ---------------------------------------------------------------------------
# Audit log: structure + no raw-key leakage
# ---------------------------------------------------------------------------

def _audit_lines(stderr: str):
    return [json.loads(l) for l in stderr.splitlines()
            if l.startswith("{") and '"decision"' in l]


def test_audit_log_covers_all_three_decisions(tmp_path, capsys):
    # Build everything first so a single capsys.readouterr() sees all of
    # stderr; reading mid-test discards earlier lines.
    c = _configured_client(tmp_path, scope="hunt.run", key_scopes=["hunt.run"])
    c.get("/x")                                        # deny_unauth
    c.get("/x", headers={"X-API-Key": "THE_KEY"})      # allow

    c2 = _configured_client(tmp_path, scope="other.scope", key_scopes=["hunt.run"])
    c2.get("/x", headers={"X-API-Key": "THE_KEY"})     # deny_scope

    err = capsys.readouterr().err
    decisions = [row["decision"] for row in _audit_lines(err)]
    assert "deny_unauth" in decisions
    assert "allow" in decisions
    assert "deny_scope" in decisions


def test_audit_never_leaks_raw_key(tmp_path, capsys):
    c = _configured_client(tmp_path, scope="hunt.run", key_scopes=["hunt.run"])
    capsys.readouterr()
    c.get("/x", headers={"X-API-Key": "THE_KEY"})
    c.get("/x", headers={"X-API-Key": "ALSO_WRONG"})
    err = capsys.readouterr().err
    # Neither the valid key nor the attempted one should ever appear in logs.
    assert "THE_KEY" not in err
    assert "ALSO_WRONG" not in err


def test_audit_records_key_name_not_hash(tmp_path, capsys):
    c = _configured_client(tmp_path, scope="hunt.run", key_scopes=["hunt.run"])
    capsys.readouterr()
    c.get("/x", headers={"X-API-Key": "THE_KEY"})
    err = capsys.readouterr().err
    row = _audit_lines(err)[-1]
    assert row["key"] == "test"
    assert "sha256" not in json.dumps(row)
