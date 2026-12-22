"""
auth.py — API-key authentication and per-key tool scoping.

Keys live hashed in a JSON file; the raw key is printed once on creation
and never persisted. `TH_API_KEYS_PATH` points at the file. Dev default is
auth OFF with a bright startup warning. Set `TH_REQUIRE_AUTH=true` in prod
so a missing/empty key file is a startup failure instead of a silent
no-auth downgrade.

HTTP semantics (RFC 7235):
  no / unknown key         -> 401 Unauthorized  ("who are you?")
  valid key, missing scope -> 403 Forbidden     ("you can't do this")

Each decision writes one JSON line to stderr for audit. Raw keys and
request bodies are never logged.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional

from fastapi import Header, HTTPException, Request

_HASH_PREFIX = "sha256:"


def hash_key(raw_key: str) -> str:
    """'sha256:<hex>' for storage. Fast hash is fine: keys are generated via
    `secrets.token_urlsafe(32)` (~256 bits of entropy), so offline brute
    force is infeasible and PBKDF2/bcrypt's slow-hash buys nothing."""
    return _HASH_PREFIX + hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


class KeyStore:
    def __init__(self, entries: Dict[str, Dict]):
        # hash -> {"name": str, "scopes": List[str]}
        self._by_hash = entries

    def verify(self, raw_key: str) -> Optional[Dict]:
        return self._by_hash.get(hash_key(raw_key))

    def __len__(self) -> int:
        return len(self._by_hash)

    @classmethod
    def load_from_path(cls, path: Path) -> "KeyStore":
        if not path.exists():
            raise FileNotFoundError(f"API keys file not found: {path}")
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        entries: Dict[str, Dict] = {}
        for e in data.get("keys", []):
            if not str(e.get("hash", "")).startswith(_HASH_PREFIX):
                raise ValueError(
                    f"Key entry {e.get('name')!r} has malformed hash — "
                    f"expected '{_HASH_PREFIX}<hex>'"
                )
            entries[e["hash"]] = {
                "name":   e["name"],
                "scopes": list(e.get("scopes", [])),
            }
        return cls(entries)


# Module-level singleton. Set by configure() at startup, read by require_scope().
_store: Optional[KeyStore] = None
_auth_enabled: bool = False


def configure(path: Optional[str] = None, require: bool = False) -> None:
    """Called once from the app factory.

    path    — keys file path (TH_API_KEYS_PATH)
    require — if True, missing/unset path is a startup error (TH_REQUIRE_AUTH)
    """
    global _store, _auth_enabled

    if path is None:
        if require:
            raise RuntimeError(
                "TH_REQUIRE_AUTH=true but TH_API_KEYS_PATH is unset — "
                "configure the keys file or clear TH_REQUIRE_AUTH."
            )
        sys.stderr.write(
            "WARNING: API-key auth is DISABLED (TH_API_KEYS_PATH unset). "
            "Every endpoint is anonymous. Set TH_REQUIRE_AUTH=true in prod.\n"
        )
        _store = None
        _auth_enabled = False
        return

    try:
        _store = KeyStore.load_from_path(Path(path))
    except FileNotFoundError:
        if require:
            raise RuntimeError(f"TH_REQUIRE_AUTH=true but keys file missing: {path}")
        sys.stderr.write(
            f"WARNING: TH_API_KEYS_PATH={path} does not exist; auth DISABLED.\n"
        )
        _store = None
        _auth_enabled = False
        return

    _auth_enabled = True
    sys.stderr.write(f"API-key auth ENABLED ({len(_store)} key(s) loaded)\n")


def configure_from_env() -> None:
    configure(
        path=os.environ.get("TH_API_KEYS_PATH"),
        require=os.environ.get("TH_REQUIRE_AUTH", "").lower() in ("1", "true", "yes"),
    )


def _audit(decision: str, *, request: Request, scope: str,
           key_name: Optional[str]) -> None:
    row = {
        "ts":         datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "key":        key_name,
        "ip":         request.client.host if request.client else None,
        "method":     request.method,
        "path":       request.url.path,
        "scope":      scope,
        "decision":   decision,
        "request_id": request.headers.get("x-request-id") or uuid.uuid4().hex[:12],
    }
    sys.stderr.write(json.dumps(row, ensure_ascii=False) + "\n")


def _scopes_match(required: str, granted: List[str]) -> bool:
    return "*" in granted or required in granted


def require_scope(scope: str) -> Callable:
    """FastAPI dependency factory: enforce `scope` on the endpoint."""

    def _dep(
        request: Request,
        x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    ):
        if not _auth_enabled:
            # Dev-mode bypass. The startup warning already said auth is off;
            # per-request audit noise here would mislead ("every request is
            # allowed") rather than inform.
            return {"name": None, "scopes": ["*"]}

        if not x_api_key:
            _audit("deny_unauth", request=request, scope=scope, key_name=None)
            raise HTTPException(
                status_code=401,
                detail="Missing X-API-Key header",
                headers={"WWW-Authenticate": "ApiKey"},
            )
        identity = _store.verify(x_api_key) if _store else None
        if identity is None:
            _audit("deny_unauth", request=request, scope=scope, key_name=None)
            raise HTTPException(
                status_code=401,
                detail="Invalid API key",
                headers={"WWW-Authenticate": "ApiKey"},
            )
        if not _scopes_match(scope, identity["scopes"]):
            _audit("deny_scope", request=request, scope=scope,
                   key_name=identity["name"])
            raise HTTPException(
                status_code=403,
                detail=f"Key lacks required scope: {scope}",
            )
        _audit("allow", request=request, scope=scope, key_name=identity["name"])
        return identity

    return _dep


def reset_for_tests() -> None:
    """Testing-only hook."""
    global _store, _auth_enabled
    _store = None
    _auth_enabled = False
