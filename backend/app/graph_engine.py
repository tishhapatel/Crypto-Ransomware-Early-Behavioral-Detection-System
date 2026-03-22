"""
Graph Correlation Engine
========================
Represents system activity as a dynamic directed graph for attack chain
reconstruction and multi-stage threat correlation.

Node types: process, file, network_connection, registry_key
Edge types: created, modified, executed, spawned, connected, injected

Capabilities:
- Build process trees from parent-child relationships
- Reconstruct full attack chains from any alert
- Assign risk scores to connected subgraphs
- Detect multi-stage attacks via graph pattern matching
"""

import time
import logging
from collections import defaultdict, deque
from typing import Dict, Any, List, Optional, Set, Tuple
from enum import Enum

logger = logging.getLogger(__name__)


class NodeType(Enum):
    PROCESS = "process"
    FILE = "file"
    NETWORK = "network"
    REGISTRY = "registry"


class EdgeType(Enum):
    SPAWNED = "spawned"         # process → process (parent-child)
    CREATED = "created"         # process → file
    MODIFIED = "modified"       # process → file
    DELETED = "deleted"         # process → file
    EXECUTED = "executed"       # process → file (loaded/executed a binary)
    CONNECTED = "connected"     # process → network
    REG_SET = "registry_set"    # process → registry
    INJECTED = "injected"       # process → process


class GraphNode:
    """A node in the activity graph."""

    def __init__(self, node_id: str, node_type: NodeType, properties: Optional[Dict[str, Any]] = None):
        self.id = node_id
        self.type = node_type
        self.properties = properties or {}
        self.risk_score = 0.0
        self.created_at = time.time()
        self.tags: Set[str] = set()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type.value,
            "properties": self.properties,
            "risk_score": round(self.risk_score, 2),
            "tags": list(self.tags),
            "created_at": self.created_at,
        }


class GraphEdge:
    """A directed edge in the activity graph."""

    def __init__(self, source_id: str, target_id: str, edge_type: EdgeType,
                 properties: Optional[Dict[str, Any]] = None):
        self.source_id = source_id
        self.target_id = target_id
        self.type = edge_type
        self.properties = properties or {}
        self.timestamp = time.time()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source_id,
            "target": self.target_id,
            "type": self.type.value,
            "properties": self.properties,
            "timestamp": self.timestamp,
        }


class GraphCorrelationEngine:
    """
    In-memory directed graph for activity correlation and attack chain reconstruction.
    Designed for single-endpoint or multi-endpoint deployment.
    """

    def __init__(self, max_nodes: int = 10000, max_age_seconds: int = 86400):
        self.nodes: Dict[str, GraphNode] = {}
        self.edges: List[GraphEdge] = []
        self.adjacency: Dict[str, List[GraphEdge]] = defaultdict(list)   # outgoing edges
        self.reverse_adj: Dict[str, List[GraphEdge]] = defaultdict(list)  # incoming edges
        self.max_nodes = max_nodes
        self.max_age = max_age_seconds
        self._stats = {"nodes_added": 0, "edges_added": 0, "chains_built": 0}

    # ── Node Operations ───────────────────────────────────────────────

    def add_node(self, node_id: str, node_type: NodeType,
                 properties: Optional[Dict[str, Any]] = None) -> GraphNode:
        """Add or update a node in the graph."""
        if node_id in self.nodes:
            node = self.nodes[node_id]
            if properties:
                node.properties.update(properties)
            return node

        node = GraphNode(node_id, node_type, properties)
        self.nodes[node_id] = node
        self._stats["nodes_added"] += 1

        # Evict oldest nodes if over capacity
        if len(self.nodes) > self.max_nodes:
            self._evict_oldest(len(self.nodes) - self.max_nodes)

        return node

    def get_node(self, node_id: str) -> Optional[GraphNode]:
        return self.nodes.get(node_id)

    def set_risk(self, node_id: str, risk_score: float, tags: Optional[List[str]] = None):
        """Set risk score and optional tags on a node."""
        node = self.nodes.get(node_id)
        if node:
            node.risk_score = risk_score
            if tags:
                node.tags.update(tags)

    # ── Edge Operations ───────────────────────────────────────────────

    def add_edge(self, source_id: str, target_id: str, edge_type: EdgeType,
                 properties: Optional[Dict[str, Any]] = None) -> GraphEdge:
        """Add a directed edge between two nodes."""
        edge = GraphEdge(source_id, target_id, edge_type, properties)
        self.edges.append(edge)
        self.adjacency[source_id].append(edge)
        self.reverse_adj[target_id].append(edge)
        self._stats["edges_added"] += 1
        return edge

    # ── Process Tree ──────────────────────────────────────────────────

    def add_process(self, pid: int, name: str, parent_pid: Optional[int] = None,
                    cmdline: str = "", hostname: str = "") -> str:
        """Add a process node and optionally link to parent."""
        node_id = f"proc:{hostname}:{pid}"
        self.add_node(node_id, NodeType.PROCESS, {
            "pid": pid,
            "name": name,
            "cmdline": cmdline,
            "hostname": hostname,
            "parent_pid": parent_pid,
        })

        if parent_pid is not None:
            parent_id = f"proc:{hostname}:{parent_pid}"
            if parent_id in self.nodes:
                self.add_edge(parent_id, node_id, EdgeType.SPAWNED)

        return node_id

    def get_process_tree(self, pid: int, hostname: str = "") -> Dict[str, Any]:
        """Reconstruct the full process tree rooted at a given PID."""
        root_id = f"proc:{hostname}:{pid}"
        if root_id not in self.nodes:
            return {"error": "Process not found"}

        # Walk up to find the root ancestor
        ancestor_id = self._find_root_ancestor(root_id)

        # Walk down from ancestor to build the tree
        tree = self._build_subtree(ancestor_id, visited=set())
        self._stats["chains_built"] += 1
        return tree

    # ── Attack Chain Reconstruction ───────────────────────────────────

    def get_attack_chain(self, node_id: str, max_depth: int = 10) -> Dict[str, Any]:
        """
        Reconstruct the full attack chain starting from any node.
        Walks both forward (effects) and backward (causes) from the node.
        Returns the connected subgraph with all related activity.
        """
        if node_id not in self.nodes:
            return {"error": "Node not found", "nodes": [], "edges": []}

        visited_nodes: Set[str] = set()
        collected_edges: List[Dict[str, Any]] = []

        # BFS both forward and backward
        queue: deque = deque([(node_id, 0)])
        visited_nodes.add(node_id)

        while queue:
            current_id, depth = queue.popleft()
            if depth >= max_depth:
                continue

            # Forward edges (effects of this node)
            for edge in self.adjacency.get(current_id, []):
                collected_edges.append(edge.to_dict())
                if edge.target_id not in visited_nodes:
                    visited_nodes.add(edge.target_id)
                    queue.append((edge.target_id, depth + 1))

            # Backward edges (causes leading to this node)
            for edge in self.reverse_adj.get(current_id, []):
                collected_edges.append(edge.to_dict())
                if edge.source_id not in visited_nodes:
                    visited_nodes.add(edge.source_id)
                    queue.append((edge.source_id, depth + 1))

        chain_nodes = [self.nodes[nid].to_dict() for nid in visited_nodes if nid in self.nodes]
        self._stats["chains_built"] += 1

        # Calculate chain risk (max risk in subgraph)
        max_risk = max((n["risk_score"] for n in chain_nodes), default=0)

        return {
            "root_node": node_id,
            "nodes": chain_nodes,
            "edges": collected_edges,
            "chain_risk": round(max_risk, 2),
            "depth": max_depth,
        }

    # ── High-Risk Subgraph ────────────────────────────────────────────

    def get_risk_subgraph(self, min_risk: float = 0.7) -> Dict[str, Any]:
        """Return all connected components where any node exceeds min_risk."""
        high_risk_nodes = {nid for nid, node in self.nodes.items() if node.risk_score >= min_risk}

        if not high_risk_nodes:
            return {"components": [], "total_high_risk_nodes": 0}

        # Expand to connected components
        components: List[Dict[str, Any]] = []
        visited: Set[str] = set()

        for seed_id in high_risk_nodes:
            if seed_id in visited:
                continue
            component = self._bfs_component(seed_id)
            visited.update(component)
            component_nodes = [self.nodes[nid].to_dict() for nid in component if nid in self.nodes]
            component_edges = [
                e.to_dict() for e in self.edges
                if e.source_id in component or e.target_id in component
            ]
            components.append({
                "nodes": component_nodes,
                "edges": component_edges,
                "max_risk": max((n["risk_score"] for n in component_nodes), default=0),
            })

        return {
            "components": sorted(components, key=lambda c: c["max_risk"], reverse=True),
            "total_high_risk_nodes": len(high_risk_nodes),
        }

    # ── Telemetry Ingestion ───────────────────────────────────────────

    def ingest_telemetry(self, telemetry: Dict[str, Any]):
        """
        Process incoming telemetry and build the graph automatically.
        Call this for every event to maintain a live activity graph.
        """
        hostname = telemetry.get("hostname", "")
        pid = telemetry.get("process_id")
        pname = telemetry.get("process_name", "unknown")

        if pid is None:
            return

        # Add the process node
        proc_id = self.add_process(pid, pname, hostname=hostname,
                                   cmdline=telemetry.get("cmdline", ""))

        # File activity
        file_path = telemetry.get("file_path")
        if file_path:
            file_id = f"file:{file_path}"
            self.add_node(file_id, NodeType.FILE, {
                "path": file_path,
                "entropy": telemetry.get("file_entropy"),
                "hash": telemetry.get("file_hash"),
            })
            mod_rate = float(telemetry.get("file_mod_rate", 0))
            if mod_rate > 0:
                self.add_edge(proc_id, file_id, EdgeType.MODIFIED, {"rate": mod_rate})

        # Network activity
        dst_ip = telemetry.get("dst_ip") or telemetry.get("ip_address")
        if dst_ip and dst_ip != "127.0.0.1":
            net_id = f"net:{dst_ip}"
            self.add_node(net_id, NodeType.NETWORK, {"ip": dst_ip})
            self.add_edge(proc_id, net_id, EdgeType.CONNECTED)

        # Registry activity
        reg_path = telemetry.get("registry_path")
        if reg_path:
            reg_id = f"reg:{reg_path}"
            self.add_node(reg_id, NodeType.REGISTRY, {"path": reg_path})
            self.add_edge(proc_id, reg_id, EdgeType.REG_SET)

        # Apply risk from telemetry
        risk = float(telemetry.get("anomaly_score", 0)) / 100.0
        if risk > 0:
            self.set_risk(proc_id, max(self.nodes[proc_id].risk_score, risk))

    # ── Graph Statistics ──────────────────────────────────────────────

    def get_stats(self) -> Dict[str, Any]:
        type_counts = defaultdict(int)
        for node in self.nodes.values():
            type_counts[node.type.value] += 1
        return {
            **self._stats,
            "total_nodes": len(self.nodes),
            "total_edges": len(self.edges),
            "node_types": dict(type_counts),
        }

    def get_all_nodes(self, node_type: Optional[NodeType] = None) -> List[Dict[str, Any]]:
        """Return all nodes, optionally filtered by type."""
        nodes = self.nodes.values()
        if node_type:
            nodes = [n for n in nodes if n.type == node_type]
        return [n.to_dict() for n in nodes]

    # ── Internal Helpers ──────────────────────────────────────────────

    def _find_root_ancestor(self, node_id: str) -> str:
        """Walk up parent edges to find the root of a process tree."""
        current = node_id
        visited = {current}
        while True:
            parents = [
                e.source_id for e in self.reverse_adj.get(current, [])
                if e.type == EdgeType.SPAWNED
            ]
            if not parents or parents[0] in visited:
                break
            current = parents[0]
            visited.add(current)
        return current

    def _build_subtree(self, node_id: str, visited: Set[str]) -> Dict[str, Any]:
        """Recursively build a tree structure from a node."""
        if node_id in visited:
            return {"id": node_id, "circular": True}
        visited.add(node_id)

        node = self.nodes.get(node_id)
        if not node:
            return {"id": node_id, "missing": True}

        children = []
        for edge in self.adjacency.get(node_id, []):
            if edge.type == EdgeType.SPAWNED:
                children.append(self._build_subtree(edge.target_id, visited))

        # Collect non-process connections (files, network, registry)
        connections = []
        for edge in self.adjacency.get(node_id, []):
            if edge.type != EdgeType.SPAWNED:
                target = self.nodes.get(edge.target_id)
                if target:
                    connections.append({
                        "edge_type": edge.type.value,
                        "target": target.to_dict(),
                    })

        result = {
            **node.to_dict(),
            "children": children,
            "connections": connections,
        }
        return result

    def _bfs_component(self, start_id: str) -> Set[str]:
        """Find all nodes connected to start_id (bidirectional)."""
        visited = set()
        queue = deque([start_id])
        visited.add(start_id)
        while queue:
            current = queue.popleft()
            for edge in self.adjacency.get(current, []):
                if edge.target_id not in visited:
                    visited.add(edge.target_id)
                    queue.append(edge.target_id)
            for edge in self.reverse_adj.get(current, []):
                if edge.source_id not in visited:
                    visited.add(edge.source_id)
                    queue.append(edge.source_id)
        return visited

    def _evict_oldest(self, count: int):
        """Remove the oldest nodes to maintain capacity."""
        sorted_nodes = sorted(self.nodes.values(), key=lambda n: n.created_at)
        for node in sorted_nodes[:count]:
            del self.nodes[node.id]
            self.adjacency.pop(node.id, None)
            self.reverse_adj.pop(node.id, None)
        # Clean orphaned edges
        valid_ids = set(self.nodes.keys())
        self.edges = [e for e in self.edges if e.source_id in valid_ids and e.target_id in valid_ids]
