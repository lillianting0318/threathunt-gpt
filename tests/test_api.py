"""
tests/test_api.py — REST API contract (api.py)

The app is built with an engine_factory that returns the stubbed `rag`
fixture from conftest.py, so these tests never load FAISS or the embedding
model. `with TestClient(app)` runs the lifespan handler, which is where the
real app loads its engine.

By default the test client runs in auth-OFF mode (TH_API_KEYS_PATH unset).
The auth-ENABLED path is covered by the fixtures at the bottom of this file.
"""
import json

import pytest
from fastapi.testclient import TestClient

import agents.answer_agent as answer_agent
from agents.answer_agent import LLMError
from api import SUMMARY_UNAVAILABLE, create_app
from auth import hash_key
from rag_engine import ICS_TECHNIQUES


@pytest.fixture
def client(rag):
    app = create_app(engine_factory=lambda: rag)
    with TestClient(app) as c:
        yield c


# ── /health ──────────────────────────────────────────────────

def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


# ── engine lifecycle ─────────────────────────────────────────

def test_engine_is_loaded_once_not_per_request(rag):
    calls = []

    def factory():
        calls.append(1)
        return rag

    with TestClient(create_app(engine_factory=factory)) as c:
        c.get("/health")
        c.get("/groups/resolve", params={"name": "APT1"})
        c.get("/techniques/T1059")

    assert len(calls) == 1


# ── /groups/resolve ──────────────────────────────────────────

def test_resolve_exact_match(client):
    r = client.get("/groups/resolve", params={"name": "apt1"})
    assert r.status_code == 200
    assert r.json() == {"query": "apt1", "group": "APT1", "match_method": "exact"}


def test_resolve_reports_how_the_group_matched(client):
    r = client.get("/groups/resolve", params={"name": "lazarus"})
    assert r.status_code == 200
    body = r.json()
    assert body["group"] == "Lazarus Group"
    assert body["match_method"] != "exact"


def test_resolve_does_not_confuse_apt1_with_apt12(client):
    r = client.get("/groups/resolve", params={"name": "APT12"})
    assert r.json()["group"] == "APT12"


def test_resolve_unknown_group_is_404(client):
    r = client.get("/groups/resolve", params={"name": "APT99"})
    assert r.status_code == 404
    assert "APT99" in r.json()["detail"]


def test_resolve_strips_whitespace(client):
    r = client.get("/groups/resolve", params={"name": "  APT1  "})
    assert r.status_code == 200
    assert r.json()["query"] == "APT1"


@pytest.mark.parametrize("params", [{}, {"name": ""}, {"name": "   "}])
def test_resolve_missing_or_blank_name_is_422(client, params):
    r = client.get("/groups/resolve", params=params)
    assert r.status_code == 422


# ── /techniques/{id} ─────────────────────────────────────────

def test_technique_found(client):
    r = client.get("/techniques/T1059")
    assert r.status_code == 200
    body = r.json()
    assert body["id"] == "T1059"
    assert body["name"] == "Command and Scripting Interpreter"
    assert body["domain"] == "enterprise-attack"


def test_technique_id_is_case_insensitive(client):
    r = client.get("/techniques/t1059")
    assert r.status_code == 200
    assert r.json()["id"] == "T1059"


def test_ics_technique_found(client):
    tid = next(iter(ICS_TECHNIQUES))
    r = client.get(f"/techniques/{tid}")
    assert r.status_code == 200
    assert r.json()["id"] == tid


def test_unknown_technique_is_404_not_a_placeholder(client):
    # T1055 is a real-looking ID that is missing from the fixture's lookup.
    # enrich_ttps() would return a placeholder for it; the API must not.
    r = client.get("/techniques/T1055")
    assert r.status_code == 404


@pytest.mark.parametrize("bad_id", ["1059", "T10", "T1059.1", "hello"])
def test_malformed_technique_id_is_422(client, bad_id):
    r = client.get(f"/techniques/{bad_id}")
    assert r.status_code == 422


# ── POST /hunt ───────────────────────────────────────────────
# The real CTI and TTP agents run against the stub engine; only the LLM
# call inside the answer agent is replaced.

def test_hunt_returns_the_full_result(client, monkeypatch):
    monkeypatch.setattr(answer_agent, "_call_llm", lambda prompt: "APT1 hunt brief")

    r = client.post("/hunt", json={"group": "apt1"})

    assert r.status_code == 200
    body = r.json()
    assert body["query"] == "apt1"
    assert body["group"] == "APT1"
    assert body["match_method"] == "exact"
    assert body["cti_summary"] == "APT1 is a China-based espionage group."
    assert body["ttp_count"] == 2
    assert [t["id"] for t in body["ttps"]] == ["T1059", "T1071"]
    assert body["hunt_summary"] == "APT1 hunt brief"
    assert body["summary_error"] is None
    for key in ("yara_rule", "kql_query", "spl_query"):
        assert body[key]


def test_hunt_still_returns_200_when_the_llm_fails(client, monkeypatch):
    def failing_llm(prompt):
        raise LLMError("Groq API error: timed out")

    monkeypatch.setattr(answer_agent, "_call_llm", failing_llm)

    r = client.post("/hunt", json={"group": "APT1"})

    assert r.status_code == 200
    body = r.json()
    assert body["hunt_summary"] is None
    assert body["summary_error"] == SUMMARY_UNAVAILABLE
    # The parts that do not depend on the LLM are all still there.
    assert body["ttp_count"] == 2
    assert body["yara_rule"]


def test_hunt_unknown_group_is_404(client, monkeypatch):
    monkeypatch.setattr(answer_agent, "_call_llm", lambda prompt: "unused")
    r = client.post("/hunt", json={"group": "APT99"})
    assert r.status_code == 404
    assert "not found" in r.json()["detail"].lower()


@pytest.mark.parametrize("payload", [{}, {"group": ""}, {"group": "   "}, {"name": "APT1"}])
def test_hunt_missing_or_blank_group_is_422(client, payload):
    r = client.post("/hunt", json=payload)
    assert r.status_code == 422


# ─── auth path ──────────────────────────────────────────────
# A keys file is written per test and TH_API_KEYS_PATH is set via
# monkeypatch, so create_app() picks it up and enables auth.

def _write_keys(tmp_path, *, key="THE_KEY", scopes=("*",), name="test-key"):
    kf = tmp_path / "keys.json"
    kf.write_text(json.dumps({
        "keys": [{
            "name":       name,
            "hash":       hash_key(key),
            "scopes":     list(scopes),
            "created_at": "2026-12-20",
        }]
    }))
    return kf


@pytest.fixture
def auth_client(rag, tmp_path, monkeypatch):
    kf = _write_keys(tmp_path)
    monkeypatch.setenv("TH_API_KEYS_PATH", str(kf))
    app = create_app(engine_factory=lambda: rag)
    with TestClient(app) as c:
        yield c


def test_health_does_not_require_a_key(auth_client):
    # Load balancers check /health without credentials; the service must
    # answer it the same whether or not auth is on.
    r = auth_client.get("/health")
    assert r.status_code == 200


def test_groups_resolve_without_key_is_401(auth_client):
    r = auth_client.get("/groups/resolve", params={"name": "APT1"})
    assert r.status_code == 401
    assert "www-authenticate" in {k.lower() for k in r.headers}


def test_groups_resolve_with_valid_wildcard_key_is_200(auth_client):
    r = auth_client.get("/groups/resolve",
                        params={"name": "APT1"},
                        headers={"X-API-Key": "THE_KEY"})
    assert r.status_code == 200
    assert r.json()["group"] == "APT1"


def test_hunt_requires_the_hunt_scope(rag, tmp_path, monkeypatch):
    # Key has groups.resolve + techniques.get but not hunt.run.
    kf = _write_keys(tmp_path, scopes=["groups.resolve", "techniques.get"])
    monkeypatch.setenv("TH_API_KEYS_PATH", str(kf))
    monkeypatch.setattr(answer_agent, "_call_llm", lambda prompt: "unused")

    app = create_app(engine_factory=lambda: rag)
    with TestClient(app) as c:
        # Same key, two endpoints, two different decisions:
        ok = c.get("/techniques/T1059", headers={"X-API-Key": "THE_KEY"})
        denied = c.post("/hunt", json={"group": "APT1"},
                        headers={"X-API-Key": "THE_KEY"})

    assert ok.status_code == 200
    assert denied.status_code == 403
    assert "hunt.run" in denied.json()["detail"]


def test_wrong_key_is_401_not_403(auth_client):
    # "Who are you?" distinction: a bogus key is 401, a valid key with
    # insufficient scope is 403. Mixing them up would break client retry logic.
    r = auth_client.get("/techniques/T1059",
                        headers={"X-API-Key": "DEFINITELY-WRONG"})
    assert r.status_code == 401


def test_prod_guardrail_startup_fails_when_file_missing(rag, tmp_path, monkeypatch):
    monkeypatch.setenv("TH_API_KEYS_PATH", str(tmp_path / "does-not-exist.json"))
    monkeypatch.setenv("TH_REQUIRE_AUTH", "true")
    with pytest.raises(RuntimeError, match="keys file missing"):
        create_app(engine_factory=lambda: rag)
