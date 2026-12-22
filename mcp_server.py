"""
ThreatHunt-GPT MCP server.

Exposes ThreatHunt-GPT's MITRE ATT&CK lookup and APT group resolution
as MCP tools, so any MCP client (e.g. Claude Desktop) can call them.

Run from the ThreatHunt-GPT repo root:
    python mcp_server.py

IMPORTANT (stdio transport):
    stdout is reserved for MCP protocol messages. Any print() to stdout
    will break the connection. Log to stderr instead (see log() below).
"""

import os
import sys
from fastmcp import FastMCP
from rag_engine import RAGEngine
import service
from auth import KeyStore


def log(msg: str) -> None:
    """Write logs to stderr so they don't corrupt the MCP stdio stream."""
    print(msg, file=sys.stderr, flush=True)


mcp = FastMCP("ThreatHunt")

# Load FAISS index + MITRE data once at startup, not on every tool call.
log("Loading RAGEngine...")
engine = RAGEngine()
log("RAGEngine ready.")


# Each tool's required scope. Kept here so the REST and MCP sides share a
# vocabulary even though their transport and enforcement differ.
TOOL_SCOPES = {
    "lookup_technique":     "mcp.lookup_technique",
    "resolve_apt_group":    "mcp.resolve_apt_group",
    "search_knowledge_base": "mcp.search_kb",
}


# stdio MCP has no notion of a per-request header, so we read the caller's key
# from TH_MCP_KEY (the client sets it when spawning the server). Enforcement
# is gated on TH_MCP_REQUIRE_AUTH so the default stdio flow stays trusted.
def _mcp_identity():
    path = os.environ.get("TH_API_KEYS_PATH")
    key = os.environ.get("TH_MCP_KEY")
    if not path or not key:
        return None
    try:
        return KeyStore.load_from_path(__import__("pathlib").Path(path)).verify(key)
    except Exception as e:
        log(f"MCP auth: key lookup failed: {e}")
        return None


def _check_scope(tool_name: str) -> None:
    """Raise if TH_MCP_REQUIRE_AUTH=true and the caller's key is missing /
    lacks the required scope. No-op otherwise (stdio trust model)."""
    if os.environ.get("TH_MCP_REQUIRE_AUTH", "").lower() not in ("1", "true", "yes"):
        return
    scope = TOOL_SCOPES[tool_name]
    identity = _mcp_identity()
    if identity is None:
        log(f'{{"decision":"deny_unauth","tool":"{tool_name}","scope":"{scope}"}}')
        raise PermissionError(f"MCP tool {tool_name!r} requires a valid TH_MCP_KEY")
    granted = identity.get("scopes", [])
    if "*" not in granted and scope not in granted:
        log(f'{{"decision":"deny_scope","tool":"{tool_name}","scope":"{scope}",'
            f'"key":"{identity["name"]}"}}')
        raise PermissionError(f"MCP key {identity['name']!r} lacks scope {scope}")
    log(f'{{"decision":"allow","tool":"{tool_name}","scope":"{scope}",'
        f'"key":"{identity["name"]}"}}')


@mcp.tool
def lookup_technique(technique_id: str) -> dict:
    """Look up a MITRE ATT&CK technique by its ID (e.g. T1059, T1566.001, T0855).

    Returns the technique name, domain, and description.
    Use this when the user mentions a specific technique ID.
    """
    _check_scope("lookup_technique")
    technique = service.lookup_technique(engine, technique_id)
    if technique is None:
        tid = service.normalize_technique_id(technique_id)
        return {"found": False, "error": f"Technique {tid} not found in ATT&CK data"}
    return {"found": True, **technique}


@mcp.tool
def resolve_apt_group(name: str) -> dict:
    """Resolve an APT group name (e.g. 'APT28', 'Lazarus') to its canonical
    MITRE ATT&CK group, CTI summary, and the techniques it uses.

    Uses a layered lookup: exact match -> word-boundary match -> FAISS semantic
    fallback (with a distance threshold). Use this when the user asks about a
    threat actor.
    """
    _check_scope("resolve_apt_group")
    group, match_method = service.resolve_group(engine, name)
    if group is None:
        return {"found": False, "query": name,
                "error": f"No ATT&CK group confidently matched '{name}'"}
    return {"found": True, "query": name, "match_method": match_method,
            **engine.full_lookup(group)}


@mcp.tool
def search_knowledge_base(query: str, top_k: int = 5) -> list[dict]:
    """Semantic search over the ThreatHunt knowledge base
    (threat-group CTI summaries + MITRE ATT&CK technique descriptions).

    Returns the top_k most relevant entries with their FAISS distance score.
    """
    _check_scope("search_knowledge_base")
    results = engine.semantic_search(query, top_k=top_k)
    return [
        {
            "title": r.get("title", ""),
            "source_type": r.get("source_type", ""),
            "score": float(r.get("score", 0.0)),
            "text": r.get("text", "")[:500],
        }
        for r in results
    ]


if __name__ == "__main__":
    mcp.run()  # default transport: stdio (what Claude Desktop uses)
