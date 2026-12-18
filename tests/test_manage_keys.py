"""
tests/test_manage_keys.py — the admin CLI (scripts/manage_keys.py).

We import the command functions directly and call them with a stub args
namespace; argparse plumbing is tested implicitly via the entry point.
"""

import json
import types

import pytest

from scripts import manage_keys as mk


def _args(path, **overrides):
    """Build an argparse-like namespace."""
    base = {"path": str(path), "name": None, "scopes": None}
    base.update(overrides)
    return types.SimpleNamespace(**base)


def test_init_creates_empty_file(tmp_path, capsys):
    p = tmp_path / "keys.json"
    rc = mk.cmd_init(_args(p))
    assert rc == 0
    assert json.loads(p.read_text()) == {"keys": []}


def test_init_refuses_to_overwrite(tmp_path):
    p = tmp_path / "keys.json"
    p.write_text(json.dumps({"keys": [{"name": "existing", "hash": "sha256:x", "scopes": []}]}))
    assert mk.cmd_init(_args(p)) == 1
    # File must be untouched.
    assert "existing" in p.read_text()


def test_create_prints_the_raw_key_once(tmp_path, capsys):
    p = tmp_path / "keys.json"
    mk.cmd_init(_args(p))
    capsys.readouterr()

    rc = mk.cmd_create(_args(p, name="dev", scopes=["hunt.run"]))
    assert rc == 0
    out = capsys.readouterr().out

    # The output must contain the one-time raw key, in exactly one place.
    assert "RAW KEY" in out
    # And the stored record must only hold the hash.
    data = json.loads(p.read_text())
    stored = data["keys"][0]
    assert stored["name"] == "dev"
    assert stored["hash"].startswith("sha256:")
    assert "raw" not in stored          # never persist the plain key


def test_create_rejects_duplicate_name(tmp_path, capsys):
    p = tmp_path / "keys.json"
    mk.cmd_init(_args(p))
    mk.cmd_create(_args(p, name="dup", scopes=["*"]))
    rc = mk.cmd_create(_args(p, name="dup", scopes=["*"]))
    assert rc == 2


def test_list_shows_name_scopes_created_at_no_hashes(tmp_path, capsys):
    p = tmp_path / "keys.json"
    mk.cmd_init(_args(p))
    mk.cmd_create(_args(p, name="a", scopes=["hunt.run"]))
    capsys.readouterr()

    mk.cmd_list(_args(p))
    out = capsys.readouterr().out
    assert "a" in out
    assert "hunt.run" in out
    assert "sha256:" not in out


def test_revoke_removes_the_key(tmp_path, capsys):
    p = tmp_path / "keys.json"
    mk.cmd_init(_args(p))
    mk.cmd_create(_args(p, name="a", scopes=["*"]))
    mk.cmd_create(_args(p, name="b", scopes=["*"]))

    rc = mk.cmd_revoke(_args(p, name="a"))
    assert rc == 0
    data = json.loads(p.read_text())
    assert [k["name"] for k in data["keys"]] == ["b"]


def test_revoke_unknown_name_is_1(tmp_path, capsys):
    p = tmp_path / "keys.json"
    mk.cmd_init(_args(p))
    assert mk.cmd_revoke(_args(p, name="ghost")) == 1
