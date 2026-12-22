"""
scripts/manage_keys.py — manage the API keys file.

    python -m scripts.manage_keys init
    python -m scripts.manage_keys create --name <> --scopes <scope> [<scope> ...]
    python -m scripts.manage_keys list
    python -m scripts.manage_keys revoke --name <name>

Reads TH_API_KEYS_PATH (default ./dev_keys.json). The raw key is printed ONCE
on creation; only its SHA-256 hash is stored, so a lost key must be revoked
and reissued.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

from auth import hash_key

DEFAULT_PATH = Path(os.environ.get("TH_API_KEYS_PATH", "dev_keys.json"))


def _load(path: Path) -> dict:
    if not path.exists():
        return {"keys": []}
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _save(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def cmd_init(args) -> int:
    path = Path(args.path)
    if path.exists():
        print(f"{path} already exists; nothing to do.", file=sys.stderr)
        return 1
    _save(path, {"keys": []})
    print(f"created {path}")
    return 0


def cmd_create(args) -> int:
    path = Path(args.path)
    data = _load(path)
    if any(k["name"] == args.name for k in data["keys"]):
        print(f"ERROR: a key named {args.name!r} already exists; revoke it first.",
              file=sys.stderr)
        return 2
    raw = secrets.token_urlsafe(32)
    data["keys"].append({
        "name":       args.name,
        "hash":       hash_key(raw),
        "scopes":     args.scopes,
        "created_at": datetime.now(timezone.utc).date().isoformat(),
    })
    _save(path, data)
    print(f"created key {args.name!r} with scopes {args.scopes}")
    print()
    print("  === RAW KEY (printed once; cannot be recovered) ===")
    print(f"  {raw}")
    print()
    return 0


def cmd_list(args) -> int:
    data = _load(Path(args.path))
    if not data["keys"]:
        print("(no keys)")
        return 0
    for k in data["keys"]:
        print(f"{k['name']:20s}  scopes={k['scopes']}  created={k['created_at']}")
    return 0


def cmd_revoke(args) -> int:
    path = Path(args.path)
    data = _load(path)
    before = len(data["keys"])
    data["keys"] = [k for k in data["keys"] if k["name"] != args.name]
    if len(data["keys"]) == before:
        print(f"no key named {args.name!r}", file=sys.stderr)
        return 1
    _save(path, data)
    print(f"revoked {args.name}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", default=str(DEFAULT_PATH),
                    help="keys file path (default: $TH_API_KEYS_PATH or ./dev_keys.json)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="create an empty keys file")

    c = sub.add_parser("create", help="create a new key")
    c.add_argument("--name", required=True)
    c.add_argument("--scopes", nargs="+", required=True,
                   help="one or more scope names, or '*' for all")

    sub.add_parser("list", help="list all keys (no hashes)")

    r = sub.add_parser("revoke", help="remove a key by name")
    r.add_argument("--name", required=True)

    args = ap.parse_args()
    handlers = {
        "init":   cmd_init,
        "create": cmd_create,
        "list":   cmd_list,
        "revoke": cmd_revoke,
    }
    return handlers[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
