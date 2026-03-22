import React, { useState, useEffect, useRef, useCallback } from 'react';
import { motion } from 'framer-motion';
import { Network, Search, Filter, Eye, AlertTriangle, Server, FileText, Database, X, RefreshCw } from 'lucide-react';

const isDev = (typeof window !== 'undefined' && window.location && (
  window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1'
));
const API_BASE = isDev ? '/api' : (import.meta.env.VITE_API_URL || 'http://localhost:8000');

function getToken() {
  try { return localStorage.getItem('token') || ''; } catch { return ''; }
}
function authHeaders() {
  const t = getToken();
  return t ? { Authorization: `Bearer ${t}` } : {};
}

const NODE_COLORS = {
  process: '#00e5ff',
  file: '#00e676',
  network: '#ff9100',
  registry: '#d500f9',
};

const NODE_ICONS = {
  process: Server,
  file: FileText,
  network: Network,
  registry: Database,
};

// ── Force-directed graph using Canvas ────────────────────────────────
function ForceGraph({ nodes, edges, onNodeClick, selectedNode }) {
  const canvasRef = useRef(null);
  const simRef = useRef({ nodes: [], edges: [], dragging: null, offset: { x: 0, y: 0 }, scale: 1, pan: { x: 0, y: 0 } });
  const animRef = useRef(null);

  useEffect(() => {
    if (!nodes.length) return;
    const sim = simRef.current;
    const W = 800, H = 500;

    // Initialize node positions with force layout seed
    sim.nodes = nodes.map((n, i) => ({
      ...n,
      x: W / 2 + (Math.random() - 0.5) * 300,
      y: H / 2 + (Math.random() - 0.5) * 300,
      vx: 0, vy: 0,
      radius: n.risk_score > 0.5 ? 12 : 8,
    }));
    sim.edges = edges.map(e => ({
      ...e,
      sourceIdx: nodes.findIndex(n => n.id === e.source),
      targetIdx: nodes.findIndex(n => n.id === e.target),
    })).filter(e => e.sourceIdx >= 0 && e.targetIdx >= 0);

    // Simple force simulation
    let running = true;
    const tick = () => {
      if (!running) return;
      const alpha = 0.1;
      const sn = sim.nodes;

      // Repulsion
      for (let i = 0; i < sn.length; i++) {
        for (let j = i + 1; j < sn.length; j++) {
          let dx = sn[j].x - sn[i].x;
          let dy = sn[j].y - sn[i].y;
          let d = Math.sqrt(dx * dx + dy * dy) || 1;
          let force = 800 / (d * d);
          sn[i].vx -= dx / d * force * alpha;
          sn[i].vy -= dy / d * force * alpha;
          sn[j].vx += dx / d * force * alpha;
          sn[j].vy += dy / d * force * alpha;
        }
      }

      // Attraction (edges)
      for (const e of sim.edges) {
        const s = sn[e.sourceIdx], t = sn[e.targetIdx];
        let dx = t.x - s.x, dy = t.y - s.y;
        let d = Math.sqrt(dx * dx + dy * dy) || 1;
        let force = (d - 80) * 0.01;
        s.vx += dx / d * force;
        s.vy += dy / d * force;
        t.vx -= dx / d * force;
        t.vy -= dy / d * force;
      }

      // Center gravity
      for (const n of sn) {
        n.vx += (W / 2 - n.x) * 0.001;
        n.vy += (H / 2 - n.y) * 0.001;
        n.vx *= 0.9;
        n.vy *= 0.9;
        if (!n._dragging) {
          n.x += n.vx;
          n.y += n.vy;
        }
        n.x = Math.max(20, Math.min(W - 20, n.x));
        n.y = Math.max(20, Math.min(H - 20, n.y));
      }

      draw();
      animRef.current = requestAnimationFrame(tick);
    };

    const draw = () => {
      const canvas = canvasRef.current;
      if (!canvas) return;
      const ctx = canvas.getContext('2d');
      const dpr = window.devicePixelRatio || 1;
      canvas.width = W * dpr;
      canvas.height = H * dpr;
      canvas.style.width = W + 'px';
      canvas.style.height = H + 'px';
      ctx.scale(dpr, dpr);

      ctx.fillStyle = '#0a0e17';
      ctx.fillRect(0, 0, W, H);

      // Grid
      ctx.strokeStyle = '#1a1f2e';
      ctx.lineWidth = 0.5;
      for (let x = 0; x < W; x += 40) {
        ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke();
      }
      for (let y = 0; y < H; y += 40) {
        ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke();
      }

      // Edges
      for (const e of sim.edges) {
        const s = sn[e.sourceIdx], t = sn[e.targetIdx];
        ctx.beginPath();
        ctx.moveTo(s.x, s.y);
        ctx.lineTo(t.x, t.y);
        ctx.strokeStyle = 'rgba(100, 116, 139, 0.3)';
        ctx.lineWidth = 1;
        ctx.stroke();

        // Edge label
        const mx = (s.x + t.x) / 2, my = (s.y + t.y) / 2;
        ctx.fillStyle = 'rgba(148, 163, 184, 0.5)';
        ctx.font = '8px monospace';
        ctx.textAlign = 'center';
        ctx.fillText(e.type || '', mx, my - 4);

        // Arrow
        const angle = Math.atan2(t.y - s.y, t.x - s.x);
        const arrowLen = 8;
        const ax = t.x - Math.cos(angle) * (t.radius || 8);
        const ay = t.y - Math.sin(angle) * (t.radius || 8);
        ctx.beginPath();
        ctx.moveTo(ax, ay);
        ctx.lineTo(ax - arrowLen * Math.cos(angle - 0.4), ay - arrowLen * Math.sin(angle - 0.4));
        ctx.lineTo(ax - arrowLen * Math.cos(angle + 0.4), ay - arrowLen * Math.sin(angle + 0.4));
        ctx.closePath();
        ctx.fillStyle = 'rgba(100, 116, 139, 0.5)';
        ctx.fill();
      }

      // Nodes
      for (const n of sn) {
        const color = NODE_COLORS[n.type] || '#ffffff';
        const isSelected = selectedNode && selectedNode.id === n.id;
        const isHighRisk = n.risk_score >= 0.7;

        // Glow for high risk
        if (isHighRisk) {
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.radius + 6, 0, Math.PI * 2);
          ctx.fillStyle = 'rgba(255, 23, 68, 0.15)';
          ctx.fill();
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.radius + 3, 0, Math.PI * 2);
          ctx.strokeStyle = 'rgba(255, 23, 68, 0.4)';
          ctx.lineWidth = 1;
          ctx.stroke();
        }

        // Selection ring
        if (isSelected) {
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.radius + 4, 0, Math.PI * 2);
          ctx.strokeStyle = '#ffffff';
          ctx.lineWidth = 2;
          ctx.stroke();
        }

        // Node circle
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2);
        ctx.fillStyle = isHighRisk ? '#ff1744' : color;
        ctx.fill();
        ctx.strokeStyle = isHighRisk ? '#ff1744' : color;
        ctx.lineWidth = 1.5;
        ctx.stroke();

        // Inner dot
        ctx.beginPath();
        ctx.arc(n.x, n.y, 2, 0, Math.PI * 2);
        ctx.fillStyle = '#0a0e17';
        ctx.fill();

        // Label
        const label = n.properties?.name || n.properties?.path?.split(/[/\\]/).pop() || n.properties?.ip || n.id.split(':').pop();
        ctx.fillStyle = '#94a3b8';
        ctx.font = '9px Inter, sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText(label?.substring(0, 16) || '', n.x, n.y + n.radius + 12);
      }
    };

    tick();
    return () => { running = false; if (animRef.current) cancelAnimationFrame(animRef.current); };
  }, [nodes, edges, selectedNode]);

  // Click handling
  const handleClick = useCallback((e) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    const sim = simRef.current;
    for (const n of sim.nodes) {
      const dx = n.x - x, dy = n.y - y;
      if (Math.sqrt(dx * dx + dy * dy) < n.radius + 4) {
        onNodeClick?.(n);
        return;
      }
    }
    onNodeClick?.(null);
  }, [onNodeClick]);

  return (
    <canvas
      ref={canvasRef}
      onClick={handleClick}
      className="w-full rounded-lg cursor-crosshair"
      style={{ height: 500, background: '#0a0e17', border: '1px solid #1e293b' }}
    />
  );
}

// ── Node Detail Panel ────────────────────────────────────────────────
function NodeDetailPanel({ node, onClose }) {
  if (!node) return null;
  const color = NODE_COLORS[node.type] || '#fff';
  const Icon = NODE_ICONS[node.type] || Server;

  return (
    <motion.div
      initial={{ opacity: 0, x: 20 }}
      animate={{ opacity: 1, x: 0 }}
      exit={{ opacity: 0, x: 20 }}
      className="absolute top-0 right-0 w-80 h-full overflow-y-auto rounded-lg"
      style={{ background: '#111827', border: '1px solid #1e293b', boxShadow: '0 0 30px rgba(0,0,0,0.5)' }}
    >
      <div className="p-4">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2">
            <Icon size={16} style={{ color }} />
            <span className="text-xs font-bold uppercase tracking-wider" style={{ color }}>{node.type}</span>
          </div>
          <button onClick={onClose} className="p-1 rounded hover:bg-white/10">
            <X size={14} className="text-gray-400" />
          </button>
        </div>

        <div className="space-y-3">
          {/* Risk Score */}
          <div className="p-3 rounded-lg" style={{ background: node.risk_score >= 0.7 ? 'rgba(255,23,68,0.1)' : 'rgba(0,229,255,0.05)', border: `1px solid ${node.risk_score >= 0.7 ? 'rgba(255,23,68,0.3)' : 'rgba(0,229,255,0.15)'}` }}>
            <div className="text-[10px] text-gray-500 uppercase tracking-wider mb-1">Risk Score</div>
            <div className="text-2xl font-black font-mono" style={{ color: node.risk_score >= 0.7 ? '#ff1744' : '#00e5ff' }}>
              {(node.risk_score * 100).toFixed(0)}%
            </div>
          </div>

          {/* ID */}
          <div>
            <div className="text-[10px] text-gray-500 uppercase tracking-wider mb-1">Node ID</div>
            <div className="text-xs text-gray-300 font-mono break-all">{node.id}</div>
          </div>

          {/* Properties */}
          {node.properties && Object.entries(node.properties).map(([k, v]) => (
            v != null && (
              <div key={k}>
                <div className="text-[10px] text-gray-500 uppercase tracking-wider mb-1">{k.replace(/_/g, ' ')}</div>
                <div className="text-xs text-gray-300 font-mono break-all">{String(v)}</div>
              </div>
            )
          ))}

          {/* Tags */}
          {node.tags && node.tags.length > 0 && (
            <div>
              <div className="text-[10px] text-gray-500 uppercase tracking-wider mb-1">Tags</div>
              <div className="flex flex-wrap gap-1">
                {node.tags.map(t => (
                  <span key={t} className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyber-warning/10 text-cyber-warning border border-cyber-warning/30">{t}</span>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </motion.div>
  );
}

// ── Main Component ───────────────────────────────────────────────────
export default function AttackGraphExplorer() {
  const [nodes, setNodes] = useState([]);
  const [edges, setEdges] = useState([]);
  const [stats, setStats] = useState(null);
  const [selectedNode, setSelectedNode] = useState(null);
  const [loading, setLoading] = useState(false);
  const [filterType, setFilterType] = useState('');
  const [minRisk, setMinRisk] = useState(0);
  const [error, setError] = useState('');

  const fetchGraph = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = new URLSearchParams();
      if (minRisk > 0) params.set('min_risk', minRisk.toFixed(2));

      let graphNodes = [], graphEdges = [];

      if (minRisk > 0) {
        // Fetch high-risk subgraph
        const res = await fetch(`${API_BASE}/graph/subgraph?${params}`, { headers: authHeaders() });
        const data = await res.json();
        for (const comp of (data.components || [])) {
          graphNodes.push(...(comp.nodes || []));
          graphEdges.push(...(comp.edges || []));
        }
      } else {
        // Fetch all nodes
        const nodeUrl = filterType ? `${API_BASE}/graph/nodes?node_type=${filterType}` : `${API_BASE}/graph/nodes`;
        const res = await fetch(nodeUrl, { headers: authHeaders() });
        const data = await res.json();
        graphNodes = data.nodes || [];

        // Fetch edges from subgraph with low threshold
        const subRes = await fetch(`${API_BASE}/graph/subgraph?min_risk=0.0`, { headers: authHeaders() });
        const subData = await subRes.json();
        for (const comp of (subData.components || [])) {
          graphEdges.push(...(comp.edges || []));
        }
      }

      // Deduplicate nodes
      const nodeMap = new Map();
      for (const n of graphNodes) nodeMap.set(n.id, n);
      setNodes([...nodeMap.values()]);
      setEdges(graphEdges);
    } catch (err) {
      setError('Failed to load graph data. Ensure backend is running.');
      console.error(err);
    }
    setLoading(false);
  }, [filterType, minRisk]);

  const fetchStats = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/graph/stats`, { headers: authHeaders() });
      setStats(await res.json());
    } catch { /* ignore */ }
  }, []);

  useEffect(() => {
    fetchGraph();
    fetchStats();
  }, [fetchGraph, fetchStats]);

  return (
    <div className="space-y-4">
      {/* Header */}
      <motion.div initial={{ opacity: 0, y: -8 }} animate={{ opacity: 1, y: 0 }} className="flex items-center gap-3">
        <div className="w-10 h-10 rounded-xl flex items-center justify-center" style={{ background: 'rgba(0, 229, 255, 0.06)', border: '1px solid rgba(0, 229, 255, 0.15)' }}>
          <Network size={20} style={{ color: '#00e5ff' }} />
        </div>
        <div>
          <h2 className="text-lg font-semibold tracking-wider uppercase text-white">Attack Graph Explorer</h2>
          <div className="flex items-center gap-2">
            <div className="w-6 h-px" style={{ background: 'linear-gradient(90deg, rgba(0,229,255,0.6), transparent)' }} />
            <p className="text-[10px] text-gray-500 font-mono uppercase tracking-wider">Process-File-Network Activity Correlation</p>
          </div>
        </div>
      </motion.div>

      {/* Stats Bar */}
      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
          {[
            { label: 'Total Nodes', value: stats.total_nodes || 0, color: '#00e5ff' },
            { label: 'Total Edges', value: stats.total_edges || 0, color: '#00e5ff' },
            { label: 'Processes', value: stats.node_types?.process || 0, color: NODE_COLORS.process },
            { label: 'Files', value: stats.node_types?.file || 0, color: NODE_COLORS.file },
            { label: 'Network', value: stats.node_types?.network || 0, color: NODE_COLORS.network },
          ].map(s => (
            <div key={s.label} className="p-3 rounded-lg" style={{ background: '#111827', border: '1px solid #1e293b' }}>
              <div className="text-[10px] text-gray-500 uppercase tracking-wider">{s.label}</div>
              <div className="text-xl font-black font-mono" style={{ color: s.color }}>{s.value}</div>
            </div>
          ))}
        </div>
      )}

      {/* Controls */}
      <div className="flex flex-wrap gap-3 items-center p-3 rounded-lg" style={{ background: '#111827', border: '1px solid #1e293b' }}>
        <select
          value={filterType}
          onChange={e => setFilterType(e.target.value)}
          className="bg-cyber-dark border border-cyber-border rounded px-3 py-1.5 text-xs outline-none focus:border-cyber-primary"
        >
          <option value="">All Types</option>
          <option value="process">Process</option>
          <option value="file">File</option>
          <option value="network">Network</option>
          <option value="registry">Registry</option>
        </select>

        <div className="flex items-center gap-2">
          <label className="text-[10px] text-gray-500 uppercase">Min Risk:</label>
          <input
            type="range"
            min="0" max="1" step="0.1"
            value={minRisk}
            onChange={e => setMinRisk(parseFloat(e.target.value))}
            className="w-24"
          />
          <span className="text-xs font-mono text-gray-400">{(minRisk * 100).toFixed(0)}%</span>
        </div>

        <button onClick={() => { fetchGraph(); fetchStats(); }} className="flex items-center gap-1.5 px-3 py-1.5 bg-cyber-primary/10 border border-cyber-primary text-cyber-primary rounded text-xs hover:bg-cyber-primary/20">
          <RefreshCw size={12} /> Refresh
        </button>

        {/* Legend */}
        <div className="flex items-center gap-3 ml-auto">
          {Object.entries(NODE_COLORS).map(([type, color]) => (
            <div key={type} className="flex items-center gap-1">
              <div className="w-2.5 h-2.5 rounded-full" style={{ background: color }} />
              <span className="text-[10px] text-gray-500 uppercase">{type}</span>
            </div>
          ))}
          <div className="flex items-center gap-1">
            <div className="w-2.5 h-2.5 rounded-full" style={{ background: '#ff1744', boxShadow: '0 0 4px #ff1744' }} />
            <span className="text-[10px] text-gray-500 uppercase">High Risk</span>
          </div>
        </div>
      </div>

      {/* Graph + Detail Panel */}
      <div className="relative">
        {loading && (
          <div className="absolute inset-0 flex items-center justify-center z-10 bg-black/40 rounded-lg">
            <div className="flex items-center gap-2 text-cyber-primary text-sm">
              <RefreshCw size={16} className="animate-spin" /> Loading graph…
            </div>
          </div>
        )}

        {error && (
          <div className="p-6 rounded-lg text-center" style={{ background: '#111827', border: '1px solid #1e293b' }}>
            <AlertTriangle size={24} className="text-cyber-warning mx-auto mb-2" />
            <p className="text-xs text-gray-400">{error}</p>
          </div>
        )}

        {!error && nodes.length === 0 && !loading && (
          <div className="p-12 rounded-lg text-center" style={{ background: '#111827', border: '1px solid #1e293b' }}>
            <Network size={32} className="text-gray-600 mx-auto mb-3" />
            <p className="text-sm text-gray-500">No graph data yet.</p>
            <p className="text-xs text-gray-600 mt-1">Graph populates as the agent sends telemetry or simulations run.</p>
          </div>
        )}

        {nodes.length > 0 && (
          <ForceGraph
            nodes={nodes}
            edges={edges}
            selectedNode={selectedNode}
            onNodeClick={setSelectedNode}
          />
        )}

        {selectedNode && (
          <NodeDetailPanel node={selectedNode} onClose={() => setSelectedNode(null)} />
        )}
      </div>
    </div>
  );
}
