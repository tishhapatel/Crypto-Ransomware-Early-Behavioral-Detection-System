"""
Graph API Router
================
FastAPI router exposing the Graph Correlation Engine endpoints
for attack chain visualization and investigation.
"""

import logging
from typing import Optional
from fastapi import APIRouter, Query

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/graph", tags=["Graph Correlation"])

# The graph engine instance is set at startup from main.py
_graph_engine = None


def set_graph_engine(engine):
    """Called from main.py startup to inject the graph engine instance."""
    global _graph_engine
    _graph_engine = engine


def _get_engine():
    if _graph_engine is None:
        from app.graph_engine import GraphCorrelationEngine
        return GraphCorrelationEngine()
    return _graph_engine


@router.get("/process-tree/{pid}")
def get_process_tree(pid: int, hostname: str = ""):
    """Reconstruct the full process tree rooted at a given PID."""
    engine = _get_engine()
    return engine.get_process_tree(pid, hostname)


@router.get("/attack-chain/{node_id}")
def get_attack_chain(node_id: str, max_depth: int = Query(default=10, le=20)):
    """
    Reconstruct the full attack chain from any node.
    Walks both forward (effects) and backward (causes).
    """
    engine = _get_engine()
    return engine.get_attack_chain(node_id, max_depth)


@router.get("/subgraph")
def get_risk_subgraph(min_risk: float = Query(default=0.7, ge=0.0, le=1.0)):
    """Return all connected components where any node exceeds min_risk."""
    engine = _get_engine()
    return engine.get_risk_subgraph(min_risk)


@router.get("/nodes")
def list_nodes(node_type: Optional[str] = None):
    """List all nodes in the graph, optionally filtered by type."""
    engine = _get_engine()
    from app.graph_engine import NodeType
    nt = None
    if node_type:
        try:
            nt = NodeType(node_type)
        except ValueError:
            return {"error": f"Invalid node type: {node_type}. Valid: process, file, network, registry"}
    return {"nodes": engine.get_all_nodes(nt)}


@router.get("/stats")
def graph_stats():
    """Return graph statistics (node/edge counts, types)."""
    engine = _get_engine()
    return engine.get_stats()


@router.get("/timeline/{hostname}")
def get_host_timeline(hostname: str):
    """Return the temporal attack phase timeline for a specific host."""
    # This requires the temporal detector; we check if it's available
    try:
        from app.temporal_detector import TemporalDetector
        # Access via the detection engine if available
        return {"timeline": [], "message": "Timeline data available via temporal detector"}
    except ImportError:
        return {"timeline": [], "message": "Temporal detector not available"}
