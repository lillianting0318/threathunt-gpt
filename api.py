"""
api.py — ThreatHunt-GPT REST API (FastAPI).

Run from the repo root:
    uvicorn api:app --reload
Interactive docs: http://127.0.0.1:8000/docs

The RAGEngine (FAISS index + embedding model + MITRE data) takes seconds to
load, so it is built once in the lifespan handler and shared by every
request through app.state, never rebuilt per request.
"""

from contextlib import asynccontextmanager
from typing import Callable, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from pydantic import BaseModel, Field

import service
from auth import audit, configure_from_env, require_scope
from ratelimit import HuntLimiter

# The real reason can name AWS roles, account IDs and parameter paths, so it
# goes to the server log (agents/answer_agent.py) and never to the caller.
SUMMARY_UNAVAILABLE = "The hunt summary is temporarily unavailable."


# ─────────────────────────────────────────────────────────────
# Response models
# ─────────────────────────────────────────────────────────────

class HealthResponse(BaseModel):
    status: str


class GroupResolution(BaseModel):
    query: str
    group: str
    match_method: str


class Technique(BaseModel):
    id: str
    name: str
    domain: str
    description: str


class HuntRequest(BaseModel):
    group: str = Field(..., min_length=1, max_length=200,
                       description="Group name or alias, e.g. APT28 or Fancy Bear")


class HuntResponse(BaseModel):
    query: str
    group: str
    match_method: str
    cti_summary: str
    ttp_count: int
    ttps: List[Technique]
    # None when the LLM call failed. summary_error is then a fixed message;
    # the reason is only in the server log.
    # Everything else in the response does not depend on the LLM.
    hunt_summary: Optional[str]
    summary_error: Optional[str]
    yara_rule: str
    kql_query: str
    spl_query: str


# ─────────────────────────────────────────────────────────────
# App factory
# ─────────────────────────────────────────────────────────────

def _default_engine():
    # Imported here so that importing api.py (e.g. in tests) never loads
    # the FAISS index or the embedding model.
    from rag_engine import RAGEngine
    return RAGEngine()


def create_app(engine_factory: Callable = _default_engine) -> FastAPI:
    """Build the app. Tests pass an engine_factory that returns a stub engine."""

    # Auth config is read from env on every create_app() so tests can toggle
    # it per-fixture via monkeypatch without needing to re-import the module.
    configure_from_env()
    limiter = HuntLimiter.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.rag = engine_factory()
        yield

    app = FastAPI(
        title="ThreatHunt-GPT API",
        description="MITRE ATT&CK group resolution, technique lookup and threat hunts.",
        version="0.1.0",
        lifespan=lifespan,
    )

    @app.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        # Health checks must work without a key; otherwise a load balancer
        # would need the API key just to decide if the service is up.
        return HealthResponse(status="ok")

    @app.get("/groups/resolve", response_model=GroupResolution)
    def resolve_group(
        request: Request,
        name: str = Query(..., min_length=1, max_length=200,
                          description="Group name or alias, e.g. APT28 or Fancy Bear"),
        _identity: dict = Depends(require_scope("groups.resolve")),
    ) -> GroupResolution:
        query = name.strip()
        if not query:
            raise HTTPException(status_code=422, detail="name must not be blank")
        group, method = service.resolve_group(request.app.state.rag, query)
        if group is None:
            raise HTTPException(status_code=404,
                                detail=f"No ATT&CK group confidently matched '{query}'")
        return GroupResolution(query=query, group=group, match_method=method)

    @app.get("/techniques/{technique_id}", response_model=Technique)
    def get_technique(
        technique_id: str,
        request: Request,
        _identity: dict = Depends(require_scope("techniques.get")),
    ) -> Technique:
        tid = service.normalize_technique_id(technique_id)
        if not service.is_valid_technique_id(tid):
            raise HTTPException(
                status_code=422,
                detail=f"'{technique_id}' is not a technique ID (expected e.g. T1059 or T1566.001)",
            )
        technique = service.lookup_technique(request.app.state.rag, tid)
        if technique is None:
            raise HTTPException(status_code=404, detail=f"Technique {tid} not found in ATT&CK data")
        return Technique(**technique)

    # A plain `def`, not `async def`: the Groq call blocks, so FastAPI runs
    # this handler in its threadpool instead of stalling the event loop.
    @app.post("/hunt", response_model=HuntResponse)
    def hunt(
        body: HuntRequest,
        request: Request,
        identity: dict = Depends(require_scope("hunt.run")),
    ) -> HuntResponse:
        query = body.group.strip()
        if not query:
            raise HTTPException(status_code=422, detail="group must not be blank")

        wait = limiter.acquire(identity["name"])
        if wait:
            audit("deny_rate", request=request, scope="hunt.run", key_name=identity["name"])
            raise HTTPException(status_code=429, detail="Hunt limit reached",
                                headers={"Retry-After": str(wait)})

        result = service.hunt(request.app.state.rag, query)
        if result["status"] != "ok":
            # Unknown group, or a known group with no CTI/TTP data.
            raise HTTPException(status_code=404, detail=result["message"])

        answer = result["answer"]
        return HuntResponse(
            query=query,
            group=result["group"],
            match_method=result["match_method"],
            cti_summary=result["cti"]["summary"],
            ttp_count=result["ttp"]["ttp_count"],
            ttps=[Technique(**t) for t in result["ttp"]["ttps"]],
            hunt_summary=answer["hunt_summary"],
            summary_error=SUMMARY_UNAVAILABLE if answer["summary_error"] else None,
            yara_rule=answer["yara_rule"],
            kql_query=answer["kql_query"],
            spl_query=answer["spl_query"],
        )

    return app


app = create_app()
