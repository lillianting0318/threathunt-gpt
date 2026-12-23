"""tests/test_ratelimit.py — /hunt call limits, and what a failed hunt reveals."""

import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

import agents.answer_agent as answer_agent
from agents.answer_agent import LLMError
from api import create_app
from auth import hash_key
from ratelimit import DAY, HuntLimiter


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def make(per_minute=2, per_day=100):
    clock = Clock()
    return HuntLimiter(per_minute, per_day, clock=clock), clock


def test_blocks_after_the_per_minute_limit_and_recovers():
    limiter, clock = make()
    assert [limiter.acquire("a") for _ in range(3)] == [0, 0, 60]
    clock.now += 59
    assert limiter.acquire("a") == 1
    clock.now += 1
    assert limiter.acquire("a") == 0


def test_one_key_does_not_use_up_another_keys_minute():
    limiter, _ = make()
    limiter.acquire("a"), limiter.acquire("a")
    assert limiter.acquire("a") > 0
    assert limiter.acquire("b") == 0


def test_daily_limit_counts_all_keys_together():
    limiter, clock = make(per_minute=10, per_day=3)
    assert [limiter.acquire(k) for k in ("a", "b", "c")] == [0, 0, 0]
    assert limiter.acquire("d") == DAY
    clock.now += DAY
    assert limiter.acquire("d") == 0


def test_parallel_calls_cannot_pass_the_limit():
    limiter, _ = make(per_minute=5)
    with ThreadPoolExecutor(20) as pool:
        waits = list(pool.map(lambda _: limiter.acquire("a"), range(200)))
    assert waits.count(0) == 5


@pytest.mark.parametrize("limits", [(0, 10), (10, 0)])
def test_limit_below_one_is_a_startup_error(limits):
    with pytest.raises(ValueError):
        HuntLimiter(*limits)


@pytest.fixture
def client(rag, tmp_path, monkeypatch):
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps({"keys": [
        {"name": "a", "hash": hash_key("KEY_A"), "scopes": ["*"]},
        {"name": "b", "hash": hash_key("KEY_B"), "scopes": ["*"]},
    ]}))
    monkeypatch.setenv("TH_API_KEYS_PATH", str(keys))
    monkeypatch.setenv("TH_HUNT_PER_MINUTE", "2")
    with TestClient(create_app(engine_factory=lambda: rag)) as c:
        yield c


def hunt(client, key):
    return client.post("/hunt", json={"group": "APT1"}, headers={"X-API-Key": key})


def test_hunt_over_the_limit_is_429_and_does_not_call_the_llm(client, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(answer_agent, "_call_llm", lambda prompt: calls.append(1) or "brief")

    assert [hunt(client, "KEY_A").status_code for _ in range(2)] == [200, 200]
    blocked = hunt(client, "KEY_A")

    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) >= 1
    assert len(calls) == 2
    assert '"decision": "deny_rate"' in capsys.readouterr().err
    # Other keys and cheaper endpoints still work.
    assert hunt(client, "KEY_B").status_code == 200
    assert client.get("/techniques/T1059", headers={"X-API-Key": "KEY_A"}).status_code == 200


def test_llm_failure_reason_is_logged_but_not_returned(client, monkeypatch, caplog):
    reason = "AccessDenied for arn:aws:sts::123456789012:assumed-role/example"

    def failing_llm(prompt):
        raise LLMError(reason)

    monkeypatch.setattr(answer_agent, "_call_llm", failing_llm)
    r = hunt(client, "KEY_A")

    assert r.status_code == 200
    assert "arn:aws" not in r.text and "123456789012" not in r.text
    assert reason in caplog.text
