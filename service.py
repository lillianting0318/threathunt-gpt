"""
service.py — shared service layer for ThreatHunt-GPT.

The Streamlit UI (app.py), the MCP server (mcp_server.py) and the REST API
(api.py) all call these functions, so a lookup behaves the same way no matter
which interface it came through. Each function takes the RAGEngine as an
argument instead of building one, so the caller decides when the (slow)
engine is loaded, and tests can pass a stub.
"""

import re
from typing import Any, Dict, Optional, Tuple

from rag_engine import ICS_TECHNIQUES
from pipeline import run_pipeline

# Enterprise (T1059), sub-technique (T1566.001) and ICS (T0855) IDs.
TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def normalize_technique_id(technique_id: str) -> str:
    return technique_id.strip().upper()


def is_valid_technique_id(technique_id: str) -> bool:
    return bool(TECHNIQUE_ID_RE.match(technique_id))


def lookup_technique(rag, technique_id: str) -> Optional[Dict[str, Any]]:
    """Return {id, name, domain, description} for a known technique, else None.

    enrich_ttps() always returns a placeholder for unknown IDs, so check the
    lookups directly first; otherwise every ID would look like it exists.
    """
    tid = normalize_technique_id(technique_id)
    if tid not in rag.mitre_lookup and tid not in ICS_TECHNIQUES:
        return None
    return rag.enrich_ttps([tid])[0]


def resolve_group(rag, name: str) -> Tuple[Optional[str], Optional[str]]:
    """Return (canonical group name, match method), or (None, None)."""
    return rag.resolve_group(name.strip())


def hunt(rag, group_name: str, llm=None) -> Dict[str, Any]:
    """Run the full CTI -> TTP -> Answer pipeline for one group."""
    return run_pipeline(group_name=group_name.strip(), rag=rag, llm=llm)
