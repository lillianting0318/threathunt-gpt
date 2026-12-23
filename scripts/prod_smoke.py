"""
scripts/prod_smoke.py — prod smoke test.

Seven probes against the deployed API, no SSH required. Each probe sends a
unique X-Request-Id so the matching audit JSON line is easy to find in
CloudWatch. Exit 0 if all probes pass, 1 otherwise.

Usage:
    TH_URL=http://<public-ip>:8000 \
    TH_ADMIN_KEY=<raw-admin-key> \
    TH_READONLY_KEY=<raw-readonly-key> \
    python -m scripts.prod_smoke

Zero dependencies beyond the standard library — runs anywhere Python 3.9+ does,
including AWS CloudShell.


ONE-TIME SETUP (Phase 0): create the two keys locally and store the hashes
in SSM. The raw keys are printed ONCE; put them in a password manager.

    # 1. Generate the keys file (hashes only).
    python -m scripts.manage_keys --path ./prod_keys.json init
    python -m scripts.manage_keys --path ./prod_keys.json create \
        --name admin    --scopes '*'
    python -m scripts.manage_keys --path ./prod_keys.json create \
        --name readonly --scopes groups.resolve techniques.get

    # 2. Upload the JSON to SSM as a SecureString in us-east-2.
    aws ssm put-parameter \
        --name /threathunt-gpt/prod/api-keys \
        --type SecureString \
        --value file://prod_keys.json \
        --region us-east-2

    # 3. Verify it round-trips.
    aws ssm get-parameter \
        --name /threathunt-gpt/prod/api-keys \
        --with-decryption --region us-east-2 \
        --query Parameter.Value --output text | jq '.keys | length'
    # expected: 2

    # 4. Remove the local copy — the authoritative one is now in SSM.
    rm prod_keys.json

The EC2 user-data script (deploy/user-data.sh) fetches this parameter on
first boot and bind-mounts it into the container as /run/secrets/api_keys.json.
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from dataclasses import dataclass
from typing import Callable, Dict, Optional, Tuple
from urllib import request as urlreq
from urllib.error import HTTPError, URLError


# ---------------------------------------------------------------------------
# HTTP helper — no `requests` dep, stdlib only
# ---------------------------------------------------------------------------

def http(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[Dict] = None,
    timeout: int = 30,
) -> Tuple[int, Dict[str, str], str]:
    """Return (status, headers-lowercased, body-text). HTTPError is captured
    as a response — we care about 401/403/404 status codes, not exceptions."""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = {"Accept": "application/json", **(headers or {})}
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    req = urlreq.Request(url, data=data, method=method, headers=req_headers)
    try:
        # Operator-supplied URL (TH_URL); this is a smoke-test tool, not
        # runtime code. Scheme-restriction isn't the mitigation we need here.
        with urlreq.urlopen(req, timeout=timeout) as resp:  # nosec B310
            return (
                resp.status,
                {k.lower(): v for k, v in resp.headers.items()},
                resp.read().decode("utf-8", errors="replace"),
            )
    except HTTPError as e:  # non-2xx — treat as a response, not an error
        return (
            e.code,
            {k.lower(): v for k, v in e.headers.items()},
            e.read().decode("utf-8", errors="replace") if e.fp else "",
        )


# ---------------------------------------------------------------------------
# Probe framework
# ---------------------------------------------------------------------------

@dataclass
class ProbeResult:
    name:       str
    passed:     bool
    detail:     str
    request_id: str


def probe(
    name: str,
    *,
    url: str,
    method: str = "GET",
    api_key: Optional[str] = None,
    body: Optional[Dict] = None,
    expect_status: int,
    extra_check: Optional[Callable[[int, Dict[str, str], str], Optional[str]]] = None,
) -> ProbeResult:
    """Run one probe. `extra_check` returns None on pass or a reason string on fail."""
    rid = uuid.uuid4().hex[:12]
    headers = {"X-Request-Id": rid}
    if api_key is not None:
        headers["X-API-Key"] = api_key

    try:
        status, resp_headers, text = http(url, method=method, headers=headers, body=body)
    except (URLError, TimeoutError) as e:
        return ProbeResult(name, False, f"transport error: {e}", rid)

    if status != expect_status:
        return ProbeResult(
            name, False,
            f"expected {expect_status}, got {status}: {text[:160]}",
            rid,
        )

    if extra_check is not None:
        reason = extra_check(status, resp_headers, text)
        if reason:
            return ProbeResult(name, False, reason, rid)

    return ProbeResult(name, True, f"HTTP {status}", rid)


# ---------------------------------------------------------------------------
# The 7 probes
# ---------------------------------------------------------------------------

def run(url_base: str, admin_key: str, readonly_key: str) -> int:
    results = []

    def _has_www_auth(_s, h, _t):
        return None if "www-authenticate" in h else "missing WWW-Authenticate header"

    def _body_has(*needles):
        def check(_s, _h, t):
            for n in needles:
                if n not in t:
                    return f"response body missing {n!r}: {t[:160]}"
            return None
        return check

    def _hunt_summary_is_string(_s, _h, t):
        try:
            payload = json.loads(t)
        except json.JSONDecodeError:
            return f"non-JSON body: {t[:160]}"
        hs = payload.get("hunt_summary")
        err = payload.get("summary_error")
        if hs is None:
            return f"hunt_summary is null (summary_error={err!r}) — Groq / SSM wiring not working"
        if not isinstance(hs, str) or not hs.strip():
            return f"hunt_summary is empty: {hs!r}"
        return None

    # 1. /health must work without a key.
    results.append(probe(
        "1. GET /health (anonymous)",
        url=f"{url_base}/health",
        expect_status=200,
        extra_check=_body_has('"status"', "ok"),
    ))

    # 2. Protected endpoint without a key: 401 + WWW-Authenticate.
    #    This also confirms auth is actually ENABLED (not silently dev-mode).
    results.append(probe(
        "2. GET /groups/resolve (no key) -> 401",
        url=f"{url_base}/groups/resolve?name=APT28",
        expect_status=401,
        extra_check=_has_www_auth,
    ))

    # 3. Invalid key must be 401, not 403: that distinction drives client
    #    retry / credential-refresh logic.
    results.append(probe(
        "3. GET /groups/resolve (bogus key) -> 401",
        url=f"{url_base}/groups/resolve?name=APT28",
        api_key="not-a-real-key-xxxxxxxxxx",
        expect_status=401,
    ))

    # 4. Read-only key hits an endpoint it has scope for.
    results.append(probe(
        "4. GET /techniques/T1059 (read-only key) -> 200",
        url=f"{url_base}/techniques/T1059",
        api_key=readonly_key,
        expect_status=200,
        extra_check=_body_has('"name"', "Command"),
    ))

    # 5. Same read-only key against /hunt (needs hunt.run): 403 + the scope
    #    name in the detail so the caller knows what to request.
    results.append(probe(
        "5. POST /hunt (read-only key) -> 403 (missing hunt.run scope)",
        url=f"{url_base}/hunt",
        method="POST",
        api_key=readonly_key,
        body={"group": "APT28"},
        expect_status=403,
        extra_check=_body_has("hunt.run"),
    ))

    # 6. Admin key end-to-end: SSM -> IAM -> KMS -> Groq -> summary string.
    #    If this passes, every piece of the deployment is working.
    results.append(probe(
        "6. POST /hunt (admin key) -> 200 + hunt_summary",
        url=f"{url_base}/hunt",
        method="POST",
        api_key=admin_key,
        body={"group": "APT28"},
        expect_status=200,
        extra_check=_hunt_summary_is_string,
    ))

    # 7. Repeated hunts hit the rate limit. The group does not exist, so these
    #    calls use up rate-limit slots but never reach Groq.
    limited = None
    for _ in range(20):
        limited = probe(
            "7. POST /hunt repeated (admin key) -> 429 + Retry-After",
            url=f"{url_base}/hunt",
            method="POST",
            api_key=admin_key,
            body={"group": "zzzz-no-such-group"},
            expect_status=429,
            extra_check=lambda _s, h, _t: None if "retry-after" in h else "missing Retry-After header",
        )
        if limited.passed:
            break
    results.append(limited)

    # Report -----------------------------------------------------------------
    print()
    print(f"{'PROBE':<55} {'STATUS':<7} REQUEST-ID    DETAIL")
    print("-" * 110)
    for r in results:
        mark = "PASS" if r.passed else "FAIL"
        print(f"{r.name:<55} {mark:<7} {r.request_id}  {r.detail}")
    print()

    passed = sum(1 for r in results if r.passed)
    total = len(results)
    print(f"summary: {passed}/{total} passed")
    if passed < total:
        print()
        print("Follow-up: search CloudWatch logs for each FAIL probe's request-id.")
        print("The audit record will say which layer rejected it (deny_unauth /")
        print("deny_scope / allow-but-LLM-failed) if the request reached the service.")
        return 1
    return 0


def _getenv(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val:
        sys.stderr.write(f"ERROR: environment variable {name} is unset\n")
        sys.exit(2)
    return val


def main() -> int:
    url = _getenv("TH_URL").rstrip("/")
    admin_key = _getenv("TH_ADMIN_KEY")
    readonly_key = _getenv("TH_READONLY_KEY")
    print(f"smoke-testing {url}")
    return run(url, admin_key, readonly_key)


if __name__ == "__main__":
    sys.exit(main())
