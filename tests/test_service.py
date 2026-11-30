"""
tests/test_service.py — shared service layer used by the UI, MCP server and API.
"""
import service


def test_lookup_technique_known(rag):
    t = service.lookup_technique(rag, " t1059 ")
    assert t["id"] == "T1059"
    assert t["name"] == "Command and Scripting Interpreter"


def test_lookup_technique_unknown_returns_none(rag):
    assert service.lookup_technique(rag, "T1055") is None


def test_resolve_group_strips_and_returns_method(rag):
    assert service.resolve_group(rag, "  APT1 ") == ("APT1", "exact")


def test_resolve_group_unknown(rag):
    assert service.resolve_group(rag, "APT99") == (None, None)


def test_hunt_delegates_to_pipeline(monkeypatch, rag):
    seen = {}

    def fake_run_pipeline(group_name, rag, llm=None):
        seen["group_name"] = group_name
        return {"status": "ok", "group": group_name}

    monkeypatch.setattr(service, "run_pipeline", fake_run_pipeline)
    assert service.hunt(rag, " APT1 ")["status"] == "ok"
    assert seen["group_name"] == "APT1"


def test_technique_id_format():
    for ok in ["T1059", "T1566.001", "T0855"]:
        assert service.is_valid_technique_id(ok)
    for bad in ["1059", "T10", "T1059.1", "t1059"]:
        assert not service.is_valid_technique_id(bad)
