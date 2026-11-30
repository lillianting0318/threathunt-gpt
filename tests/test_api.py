"""
tests/test_api.py — REST API contract (api.py)

The app is built with an engine_factory that returns the stubbed `rag`
fixture from conftest.py, so these tests never load FAISS or the embedding
model. `with TestClient(app)` runs the lifespan handler, which is where the
real app loads its engine.
"""
import pytest
from fastapi.testclient import TestClient

import agents.answer_agent as answer_agent
from agents.answer_agent import LLMError
from api import create_app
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
    assert body["summary_error"] == "Groq API error: timed out"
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
