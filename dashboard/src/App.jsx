import React, { useState, useEffect, useRef } from 'react';
console.log("App.jsx module is evaluating...");
import { AnimatePresence } from 'framer-motion';
// eslint-disable-next-line no-unused-vars
import { motion } from 'framer-motion';
import { Shield, Activity, FileText, AlertTriangle, Lock, Unlock, Server, Terminal, Zap, Cpu, Network, Database, History, BarChart3, Settings, Upload, Crosshair } from 'lucide-react';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, AreaChart, Area, BarChart, Bar, Cell, RadarChart, Radar, PolarGrid, PolarAngleAxis, PolarRadiusAxis } from 'recharts';
import clsx from 'clsx';
import AttackGraphExplorer from './components/AttackGraphExplorer';
import DetectionExplainer from './components/DetectionExplainer';
import IncidentTimeline from './components/IncidentTimeline';
import TrustPanel from './components/TrustPanel';

// Use the Vite proxy when running on any localhost origin
const isDev = (typeof window !== 'undefined' && window.location && (
  window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1'
));
// Using the Vite proxy (/api) for dev, and environment variables or fallback for production
const API_BASE = isDev ? '/api' : (import.meta.env.VITE_API_URL || 'http://localhost:8000');
const WS_BASE = isDev 
  ? `ws://${window.location.host}/api` 
  : (import.meta.env.VITE_WS_URL || API_BASE.replace(/^http/, 'ws'));

function getToken() {
  try { return localStorage.getItem('token') || ''; } catch { return ''; }
}
function setStoredToken(t) {
  try { localStorage.setItem('token', t); } catch (e) { console.error('Error setting token', e); }
}
function clearToken() {
  try { localStorage.removeItem('token'); } catch (e) { console.error('Error clearing token', e); }
}
async function ensureToken() {
  // Production: never auto-create users. Just return stored token.
  return getToken();
}
function authHeaders() {
  const t = getToken();
  return t ? { Authorization: `Bearer ${t}` } : {};
}


async function fetchWithFallback(url, options = {}) {
  // If url already starts with http, use as-is.
  // If url already starts with API_BASE (e.g. /api/...), use as-is to avoid double prefix.
  // Otherwise, prepend API_BASE.
  let u;
  if (url.startsWith('http')) {
    u = url;
  } else if (API_BASE && url.startsWith(API_BASE)) {
    u = url;
  } else {
    u = `${API_BASE}/${url.startsWith('/') ? url.slice(1) : url}`;
  }
  try {
    const r = await fetch(u, options);
    if (r.status === 401 || r.status === 403) {
      console.warn('Auth error:', r.status, u);
      clearToken();
      return r;
    }
    return r;
  } catch (e) {
    console.error('Fetch error for:', u, e);
    throw e;
  }
}

// ── Login Page ──────────────────────────────────────────────
function LoginPage({ onLogin }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    if (!username || !password) { setError('Username and password are required.'); return; }
    setLoading(true); setError('');
    try {
      const r = await fetch(`${API_BASE}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
      });
      const d = await r.json();
      if (!r.ok) { setError(d.detail || 'Invalid credentials'); setLoading(false); return; }
      setStoredToken(d.access_token);
      onLogin();
    } catch {
      setError('Cannot reach server. Check your connection.');
    }
    setLoading(false);
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-cyber-dark">
      <div
        className="w-full max-w-sm glass-panel p-8 space-y-6"
        style={{ opacity: 1, transform: 'none' }}
      >
        <div className="text-center">
          <h1 className="text-2xl font-black tracking-wider">RANSOMWARE<span className="text-cyber-primary">GUARD</span> AI</h1>
          <p className="text-xs text-gray-500 mt-1 font-mono uppercase">Secure Login</p>
        </div>
        <form onSubmit={submit} className="space-y-4">
          <div>
            <label className="block text-xs text-gray-400 mb-1">Username</label>
            <input
              autoFocus
              value={username}
              onChange={e => setUsername(e.target.value)}
              className="w-full bg-cyber-dark border border-cyber-border rounded px-3 py-2 text-sm outline-none focus:border-cyber-primary transition-colors"
              placeholder="admin"
              autoComplete="username"
            />
          </div>
          <div>
            <label className="block text-xs text-gray-400 mb-1">Password</label>
            <input
              type="password"
              value={password}
              onChange={e => setPassword(e.target.value)}
              className="w-full bg-cyber-dark border border-cyber-border rounded px-3 py-2 text-sm outline-none focus:border-cyber-primary transition-colors"
              placeholder="••••••••"
              autoComplete="current-password"
            />
          </div>
          {error && (
            <div className="text-xs text-cyber-danger border border-cyber-danger/30 bg-cyber-danger/10 rounded px-3 py-2">
              {error}
            </div>
          )}
          <button
            type="submit"
            disabled={loading}
            className="w-full py-2 bg-cyber-primary/10 border border-cyber-primary text-cyber-primary font-bold rounded hover:bg-cyber-primary/20 transition-all disabled:opacity-50"
          >
            {loading ? 'Authenticating…' : 'Login'}
          </button>
        </form>
      </div>
    </div>
  );
}

// ── Particle Field Component ──
const ParticleField = ({ count = 20, color = 'rgba(0,255,157,0.3)' }) => {
  const [particles] = useState(() => 
    Array.from({ length: count }, (_, i) => {
      const r1 = Math.random(), r2 = Math.random(), r3 = Math.random(), r4 = Math.random(), r5 = Math.random();
      return {
        id: i,
        left: `${r1 * 100}%`,
        delay: `${r2 * 8}s`,
        duration: `${6 + r3 * 8}s`,
        size: `${1 + r4 * 2}px`,
        drift: `${-30 + r5 * 60}px`,
      };
    })
  );
  return (
    <div className="particle-field">
      {particles.map(p => (
        <div
          key={p.id}
          className="particle"
          style={{
            left: p.left,
            width: p.size,
            height: p.size,
            background: color,
            animationDelay: p.delay,
            animationDuration: p.duration,
            '--drift': p.drift,
          }}
        />
      ))}
    </div>
  );
};

// ── SOC Page Header ──
const HoloPageHeader = ({ icon, title, subtitle, color = '#00e5ff' }) => {
  const IconComp = icon;
  return (
  <motion.div
    initial={{ opacity: 0, y: -8 }}
    animate={{ opacity: 1, y: 0 }}
    transition={{ duration: 0.4 }}
    className="flex items-center gap-3 mb-3"
  >
    <div className="w-10 h-10 rounded-xl flex items-center justify-center"
      style={{ background: `${color}10`, border: `1px solid ${color}25` }}>
      <IconComp size={20} style={{ color }} />
    </div>
    <div>
      <h2 className="text-lg font-semibold tracking-wider uppercase text-white">{title}</h2>
      <div className="flex items-center gap-2">
        <div className="w-6 h-px" style={{ background: `linear-gradient(90deg, ${color}60, transparent)` }} />
        <p className="text-[10px] text-gray-500 font-mono uppercase tracking-wider">{subtitle}</p>
      </div>
    </div>
  </motion.div>
  );
};

// ── SOC Stat Card ──
const StatCard = ({ title, value, icon, color, trend }) => {
  const CardIcon = icon;
  const cardRef = useRef(null);
  const colorMap = {
    'cyber-primary': '#00e5ff', 'cyber-secondary': '#00e5ff',
    'cyber-danger': '#ff1744', 'cyber-warning': '#ffb300',
  };
  const hex = colorMap[color] || '#00e5ff';

  const handleMouseMove = (e) => {
    const card = cardRef.current;
    if (!card) return;
    const rect = card.getBoundingClientRect();
    const x = (e.clientX - rect.left) / rect.width - 0.5;
    const y = (e.clientY - rect.top) / rect.height - 0.5;
    card.style.transform = `perspective(800px) rotateY(${x * 8}deg) rotateX(${-y * 8}deg) scale(1.02)`;
  };
  const handleMouseLeave = () => {
    if (cardRef.current) cardRef.current.style.transform = 'perspective(800px) rotateY(0) rotateX(0) scale(1)';
  };

  return (
    <motion.div
      ref={cardRef}
      initial={{ opacity: 0, y: 30, rotateX: -10 }}
      animate={{ opacity: 1, y: 0, rotateX: 0 }}
      transition={{ duration: 0.6, ease: 'easeOut' }}
      onMouseMove={handleMouseMove}
      onMouseLeave={handleMouseLeave}
      className="holo-card holo-shimmer cyber-corners p-6 relative group cursor-default"
      style={{ transition: 'transform 0.15s ease-out, box-shadow 0.3s, border-color 0.3s' }}
    >
      {/* Scan line */}
      <div className="absolute inset-0 overflow-hidden rounded-xl pointer-events-none">
        <motion.div
          className="absolute left-0 w-full h-px"
          style={{ background: `linear-gradient(90deg, transparent, ${hex}40, transparent)` }}
          animate={{ top: ['-2px', '100%'] }}
          transition={{ duration: 3, repeat: Infinity, ease: 'linear' }}
        />
      </div>
      {/* Background glow icon */}
      <div className="absolute top-0 right-0 p-3 transition-all duration-500 opacity-[0.06] group-hover:opacity-[0.15] group-hover:scale-110" style={{ color: hex }}>
        <CardIcon size={72} />
      </div>
      {/* Icon with neon ring */}
      <div className="flex items-center gap-3 mb-3 relative z-10">
        <div className="relative">
          <motion.div
            className="p-2.5 rounded-lg"
            style={{
              background: `linear-gradient(135deg, ${hex}15, ${hex}05)`,
              border: `1px solid ${hex}30`,
              boxShadow: `0 0 12px ${hex}20`,
            }}
            animate={{ boxShadow: [`0 0 12px ${hex}20`, `0 0 20px ${hex}30`, `0 0 12px ${hex}20`] }}
            transition={{ duration: 2, repeat: Infinity }}
          >
            <CardIcon size={18} style={{ color: hex }} />
          </motion.div>
        </div>
        <h3 className="text-gray-400 text-xs font-medium uppercase tracking-wider">{title}</h3>
      </div>
      {/* Value with counter animation */}
      <div className="flex items-end gap-2 relative z-10">
        <motion.span
          key={value}
          initial={{ opacity: 0, y: 10, scale: 0.9 }}
          animate={{ opacity: 1, y: 0, scale: 1 }}
          className="text-3xl font-black font-mono"
          style={{ color: hex, textShadow: `0 0 20px ${hex}40` }}
        >
          {value}
        </motion.span>
        {trend && (
          <motion.span
            initial={{ opacity: 0, x: -5 }}
            animate={{ opacity: 1, x: 0 }}
            className={`text-xs mb-1.5 font-bold ${trend > 0 ? 'text-cyber-danger' : 'text-cyber-primary'}`}
          >
            {trend > 0 ? '▲' : '▼'} {Math.abs(trend)}%
          </motion.span>
        )}
      </div>
      {/* Bottom accent line */}
      <div className="absolute bottom-0 left-4 right-4 h-px overflow-hidden rounded-full">
        <motion.div
          className="h-full"
          style={{ background: `linear-gradient(90deg, transparent, ${hex}, transparent)` }}
          animate={{ x: ['-100%', '100%'] }}
          transition={{ duration: 3, repeat: Infinity, ease: 'linear' }}
        />
      </div>
      {/* Neon color-coded accent bar */}
      <div className="neon-accent-bar" style={{ background: hex, boxShadow: `0 0 8px ${hex}40` }} />
    </motion.div>
  );
};

// ── Threat Level Orb (Hero Section) ──
const ThreatLevelOrb = ({ score = 0 }) => {
  const threatLevel = score > 85 ? 'CRITICAL' : score > 50 ? 'WARNING' : 'SAFE';
  const threatColor = score > 85 ? '#ff1744' : score > 50 ? '#ffb300' : '#00e5ff';
  const threatClass = score > 85 ? 'threat-critical' : score > 50 ? 'threat-warning' : 'threat-safe';

  return (
    <motion.div
      initial={{ opacity: 0, scale: 0.8 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ duration: 0.6, ease: 'easeOut' }}
      className={`glass-panel ${threatClass} card-scan-line`}
    >
      <div className="threat-orb-container">
        <p className="soc-section-title w-full text-center" style={{ borderBottom: 'none', marginBottom: 8, paddingBottom: 0 }}>
          <span style={{ position: 'relative' }}>System Threat Level</span>
        </p>
        <div className="threat-orb" style={{ borderColor: `${threatColor}50`, background: `radial-gradient(circle, ${threatColor}08, transparent 70%)` }}>
          {/* Rotating dashed ring */}
          <div className="threat-orb-ring" style={{ borderColor: threatColor }} />
          {/* Outer solid ring */}
          <div className="threat-orb-ring-2" style={{ borderColor: threatColor }} />
          {/* Pulsing ring */}
          <div className="threat-orb-pulse" style={{ borderColor: `${threatColor}60` }} />
          {/* Score */}
          <motion.span
            key={score}
            initial={{ scale: 0.8, opacity: 0 }}
            animate={{ scale: 1, opacity: 1 }}
            className="text-4xl font-black font-mono"
            style={{ color: threatColor, textShadow: `0 0 30px ${threatColor}50` }}
          >
            {Math.round(score)}
          </motion.span>
          <span className="text-[10px] font-mono text-gray-500 mt-1">RISK %</span>
        </div>
        {/* Status label */}
        <motion.div
          key={threatLevel}
          initial={{ opacity: 0, y: 5 }}
          animate={{ opacity: 1, y: 0 }}
          className="mt-4 px-4 py-1.5 rounded-full text-[11px] font-bold tracking-wider font-mono"
          style={{
            color: threatColor,
            background: `${threatColor}10`,
            border: `1px solid ${threatColor}30`,
            boxShadow: `0 0 12px ${threatColor}15`,
          }}
        >
          ● {threatLevel}
        </motion.div>
      </div>
    </motion.div>
  );
};

const RiskGauge = ({ score }) => {
  const color = score > 70 ? 'text-cyber-danger' : score > 30 ? 'text-cyber-warning' : 'text-cyber-primary';
  const borderColor = score > 70 ? 'border-cyber-danger' : score > 30 ? 'border-cyber-warning' : 'border-cyber-primary';

  return (
    <div className="glass-panel p-6 flex flex-col items-center justify-center h-full">
      <h3 className="text-gray-400 text-sm font-medium mb-4">Real-time Risk Score</h3>
      <div className={`relative w-40 h-40 rounded-full border-8 ${borderColor} flex items-center justify-center shadow-[0_0_20px_rgba(0,0,0,0.5)]`}>
        <div className="text-center">
          <span className={`text-4xl font-bold ${color} cyber-text-glow`}>{Math.round(score)}</span>
          <p className="text-xs text-gray-500 uppercase mt-1">Probability</p>
        </div>
        {/* Animated pulse ring for high risk */}
        {score > 70 && (
          <div className={`absolute inset-0 rounded-full border-4 ${borderColor} animate-ping opacity-20`}></div>
        )}
      </div>
      <div className="mt-4 text-center">
        <p className={`text-lg font-bold ${color}`}>
          {score > 90 ? 'CRITICAL THREAT' : score > 70 ? 'HIGH RISK' : score > 30 ? 'SUSPICIOUS' : 'SAFE'}
        </p>
      </div>
    </div>
  );
};

const ProcessTree = ({ process }) => (
  <div className="glass-panel p-4 h-full overflow-y-auto font-mono text-xs">
    <h3 className="text-gray-400 text-sm font-medium mb-3 flex items-center gap-2">
      <Terminal size={16} /> Process Activity
    </h3>
    <div className="space-y-2">
      {process ? (
        <motion.div
          key={process.process_id}
          initial={{ opacity: 0, x: -10 }}
          animate={{ opacity: 1, x: 0 }}
          className="border-l-2 border-cyber-border pl-3 py-1"
        >
          <div className="flex items-center gap-2 text-cyber-secondary">
            <span className="opacity-50">[{process.timestamp}]</span>
            <span className="font-bold">{process.process_name}</span>
            <span className="text-gray-500">(PID: {process.process_id})</span>
          </div>
          <div className="mt-1 pl-4 grid grid-cols-2 gap-2 text-gray-400">
            <div>Entropy: <span className={process.file_entropy > 7 ? 'text-cyber-danger' : 'text-gray-300'}>{process.file_entropy.toFixed(2)}</span></div>
            <div>Crypto Ops: <span className={process.crypto_api_usage > 10 ? 'text-cyber-warning' : 'text-gray-300'}>{process.crypto_api_usage}</span></div>
            <div>Shadow Copy Del: <span className={process.shadow_copy_del ? 'text-cyber-danger font-bold' : 'text-gray-500'}>{process.shadow_copy_del ? 'DETECTED' : 'No'}</span></div>
          </div>
        </motion.div>
      ) : (
        <div className="text-gray-600 italic text-center py-10">Waiting for process data...</div>
      )}
    </div>
  </div>
);

const RealTimePanel = ({ rows, onView, onKill, onSnapshot, onExport }) => {
  return (
    <div className="glass-panel p-6 h-full">
      <h3 className="text-gray-400 text-sm font-medium mb-4">Real-Time Monitoring</h3>
      <div className="overflow-auto" style={{ maxHeight: '40vh' }}>
        <table className="min-w-full text-xs">
          <thead className="sticky top-0 bg-cyber-panel/80 backdrop-blur-md">
            <tr className="text-left text-gray-400">
              <th className="px-3 py-2 border-b border-cyber-border">PID</th>
              <th className="px-3 py-2 border-b border-cyber-border">Process</th>
              <th className="px-3 py-2 border-b border-cyber-border">Files Mod/sec</th>
              <th className="px-3 py-2 border-b border-cyber-border">Entropy Spike</th>
              <th className="px-3 py-2 border-b border-cyber-border">Rename Rate</th>
              <th className="px-3 py-2 border-b border-cyber-border">Risk</th>
              <th className="px-3 py-2 border-b border-cyber-border">Decision</th>
              <th className="px-3 py-2 border-b border-cyber-border">Actions</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r, i) => (
              <tr key={i} className="border-b border-cyber-border/60 hover:bg-cyber-panel/40">
                <td className="px-3 py-2">{r.pid}</td>
                <td className="px-3 py-2">{r.process}</td>
                <td className="px-3 py-2">{typeof r.filesMod === 'number' ? r.filesMod.toFixed(2) : '-'}</td>
                <td className="px-3 py-2">{r.entropySpike ? <span className="text-cyber-danger font-bold">Yes</span> : 'No'}</td>
                <td className="px-3 py-2">{r.renameRate != null ? (r.renameRate.toFixed ? r.renameRate.toFixed(2) : r.renameRate) : '-'}</td>
                <td className="px-3 py-2">{Math.round(r.risk)}</td>
                <td className="px-3 py-2">{r.decision}</td>
                <td className="px-3 py-2">
                  <div className="flex gap-2">
                    <button onClick={() => onView(r)} className="px-2 py-1 border border-cyber-secondary text-cyber-secondary rounded hover:bg-cyber-secondary/10">View</button>
                    <button onClick={() => onKill(r)} className="px-2 py-1 border border-cyber-danger text-cyber-danger rounded hover:bg-cyber-danger/10">Kill</button>
                    <button onClick={() => onSnapshot(r)} className="px-2 py-1 border border-cyber-primary text-cyber-primary rounded hover:bg-cyber-primary/10">Snapshot</button>
                    <button onClick={() => onExport(r)} className="px-2 py-1 border border-cyber-border text-gray-300 rounded hover:bg-cyber-panel">Export</button>
                  </div>
                </td>
              </tr>
            ))}
            {rows.length === 0 && <tr><td colSpan="8" className="px-3 py-10 text-center text-gray-500">No live events</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
};

const EntropyGraph = ({ data }) => (
  <div className="glass-panel p-6 h-full min-h-[250px]">
    <h3 className="text-gray-400 text-sm font-medium mb-4 flex items-center gap-2">
      <Activity size={16} /> File Entropy Velocity
    </h3>
    <ResponsiveContainer width="100%" height="100%">
      <AreaChart data={data}>
        <defs>
          <linearGradient id="colorEntropy" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor="#ff0055" stopOpacity={0.3} />
            <stop offset="95%" stopColor="#ff0055" stopOpacity={0} />
          </linearGradient>
        </defs>
        <CartesianGrid strokeDasharray="3 3" stroke="#333" vertical={false} />
        <XAxis dataKey="time" hide />
        <YAxis domain={[0, 8]} stroke="#666" tick={{ fontSize: 10 }} />
        <Tooltip
          contentStyle={{ backgroundColor: '#111', borderColor: '#333', color: '#fff' }}
          itemStyle={{ color: '#ff0055' }}
        />
        <Area
          type="monotone"
          dataKey="entropy"
          stroke="#ff0055"
          fillOpacity={1}
          fill="url(#colorEntropy)"
          isAnimationActive={false}
        />
      </AreaChart>
    </ResponsiveContainer>
  </div>
);

const FeatureImportanceChart = ({ importances }) => {
  const data = Object.entries(importances).map(([name, value]) => ({
    name: name.replace(/_/g, ' '),
    value: value * 100
  })).sort((a, b) => b.value - a.value);

  return (
    <div className="glass-panel p-6 h-full min-h-[250px]">
      <h3 className="text-gray-400 text-sm font-medium mb-4 flex items-center gap-2">
        <BarChart3 size={16} /> Feature Influence Ranking
      </h3>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical">
          <CartesianGrid strokeDasharray="3 3" stroke="#333" horizontal={false} />
          <XAxis type="number" hide />
          <YAxis dataKey="name" type="category" stroke="#999" fontSize={10} width={120} />
          <Tooltip
            cursor={{ fill: '#222' }}
            contentStyle={{ backgroundColor: '#111', borderColor: '#333' }}
          />
          <Bar dataKey="value" radius={[0, 4, 4, 0]}>
            {data.map((entry, index) => (
              <Cell key={`cell-${index}`} fill={index === 0 ? '#00ff9d' : '#00b8ff'} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
};

const FeatureSnapshot = () => {
  const [snapshot, setSnapshot] = useState(null);
  const [error, setError] = useState('');
  useEffect(() => {
    const load = async () => {
      try {
        await ensureToken();
        const r = await fetchWithFallback(`${API_BASE}/events?limit=1`, { headers: authHeaders() });
        const d = await r.json();
        const item = (d.items && d.items[0]) || null;
        if (item && item.details) {
          try {
            const obj = JSON.parse(item.details);
            setSnapshot(obj);
          } catch {
            setSnapshot(null);
          }
        } else {
          setSnapshot(null);
        }
      } catch {
        setError('Failed to load feature snapshot');
      }
    };
    load();
    const id = setInterval(load, 5000);
    return () => clearInterval(id);
  }, []);
  const entries = snapshot ? Object.entries(snapshot) : [];
  return (
    <div className="glass-panel p-6 h-full min-h-[250px]">
      <h3 className="text-gray-400 text-sm font-medium mb-4 flex items-center gap-2">
        <BarChart3 size={16} /> Latest Feature Snapshot
      </h3>
      {!snapshot && <div className="text-xs text-gray-500">{error || 'No snapshot yet'}</div>}
      {snapshot && (
        <div className="grid grid-cols-2 md:grid-cols-3 gap-2 text-xs">
          {entries.map(([k, v]) => (
            <div key={k} className="flex items-center justify-between bg-cyber-dark/40 border border-cyber-border rounded px-2 py-1">
              <span className="text-gray-400 truncate">{k.replace(/_/g, ' ')}</span>
              <span className="font-mono ml-2">{typeof v === 'number' ? (Number.isInteger(v) ? v : v.toFixed(3)) : String(v)}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

const MonitorControls = () => {
  const [path, setPath] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState('');
  const promoteIfNeeded = async () => {
    try {
      await ensureToken();
      await fetchWithFallback(`${API_BASE}/admin/promote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ username: 'admin', role: 'ADMIN' })
      });
    } catch { /* ignore promotion error */ }
  };
  const start = async () => {
    if (!path) { setMsg('Enter a folder path'); return; }
    setBusy(true); setMsg('');
    try {
      await promoteIfNeeded();
      const qs = new URLSearchParams({ path });
      const r = await fetchWithFallback(`${API_BASE}/monitor/start?${qs.toString()}`, { method: 'POST', headers: authHeaders() });
      if (!r.ok) {
        const t = await r.text();
        setMsg(`Start failed: ${r.status} ${t}`);
      } else {
        setMsg('Monitor started');
      }
    } catch {
      setMsg('Start failed');
    } finally { setBusy(false); }
  };
  const stop = async () => {
    if (!path) { setMsg('Enter the same folder path'); return; }
    setBusy(true); setMsg('');
    try {
      await promoteIfNeeded();
      const qs = new URLSearchParams({ path });
      const r = await fetchWithFallback(`${API_BASE}/monitor/stop?${qs.toString()}`, { method: 'POST', headers: authHeaders() });
      if (!r.ok) {
        const t = await r.text();
        setMsg(`Stop failed: ${r.status} ${t}`);
      } else {
        setMsg('Monitor stopped');
      }
    } catch {
      setMsg('Stop failed');
    } finally { setBusy(false); }
  };
  return (
    <div className="glass-panel p-6 h-full">
      <h3 className="text-gray-400 text-sm font-medium mb-3">File Monitor Control</h3>
      <div className="flex flex-col md:flex-row gap-2">
        <input
          value={path}
          onChange={e => setPath(e.target.value)}
          placeholder="C:\\Path\\To\\Watch"
          className="flex-1 bg-cyber-panel border border-cyber-border rounded px-3 py-2 text-sm outline-none focus:border-cyber-primary"
        />
        <button onClick={start} disabled={busy} className="px-4 py-2 bg-cyber-primary/10 border border-cyber-primary text-cyber-primary rounded text-sm hover:bg-cyber-primary/20">
          Start
        </button>
        <button onClick={stop} disabled={busy} className="px-4 py-2 bg-cyber-danger/10 border border-cyber-danger text-cyber-danger rounded text-sm hover:bg-cyber-danger/20">
          Stop
        </button>
      </div>
      {msg && <div className="text-xs text-gray-400 mt-2">{msg}</div>}
      <div className="text-[10px] text-gray-500 mt-1">Admin required; the app attempts promotion in dev.</div>
    </div>
  );
};

const BehavioralHeatmap = ({ riskScore }) => {
  const sectors = [
    { name: 'File System', icon: FileText, risk: riskScore > 70 ? 0.9 : 0.1 },
    { name: 'Registry', icon: Database, risk: riskScore > 80 ? 0.8 : 0.2 },
    { name: 'Network', icon: Network, risk: riskScore > 60 ? 0.7 : 0.3 },
    { name: 'Memory', icon: Cpu, risk: riskScore > 90 ? 0.95 : 0.05 },
  ];

  return (
    <div className="glass-panel p-6 h-full">
      <h3 className="text-gray-400 text-sm font-medium mb-4 flex items-center gap-2">
        <Activity size={16} /> Behavioral Anomaly Heatmap
      </h3>
      <div className="grid grid-cols-2 gap-4 h-[calc(100%-2rem)]">
        {sectors.map((sector) => (
          <div key={sector.name} className="relative rounded-lg border border-cyber-border overflow-hidden bg-cyber-dark/40 flex flex-col items-center justify-center p-4">
            <div
              className="absolute inset-0 opacity-20 transition-all duration-1000"
              style={{
                backgroundColor: sector.risk > 0.7 ? '#ff0055' : sector.risk > 0.4 ? '#ffbe0b' : '#00ff9d',
                boxShadow: `inset 0 0 20px ${sector.risk > 0.7 ? '#ff0055' : '#00ff9d'}`
              }}
            ></div>
            <sector.icon size={24} className={sector.risk > 0.7 ? 'text-cyber-danger' : 'text-cyber-primary'} />
            <span className="text-[10px] mt-2 text-gray-400 uppercase tracking-tighter">{sector.name}</span>
            <span className={`text-xs font-bold mt-1 ${sector.risk > 0.7 ? 'text-cyber-danger' : 'text-cyber-primary'}`}>
              {(sector.risk * 100).toFixed(0)}% ANOMALY
            </span>
          </div>
        ))}
      </div>
    </div>
  );
};

const AttackTimeline = ({ events }) => (
  <div className="glass-panel p-6 h-full overflow-y-auto">
    <h3 className="text-gray-400 text-sm font-medium mb-4 flex items-center gap-2">
      <History size={16} /> Attack Progression Timeline
    </h3>
    <div className="relative border-l border-cyber-border ml-2 pl-6 space-y-6">
      {events.map((event, i) => (
        <motion.div
          key={i}
          initial={{ opacity: 0, x: -20 }}
          animate={{ opacity: 1, x: 0 }}
          className="relative"
        >
          <div className={clsx(
            "absolute -left-[31px] top-1 w-2.5 h-2.5 rounded-full border-2 border-cyber-dark shadow-[0_0_8px_rgba(0,0,0,0.8)]",
            event.type === 'danger' ? 'bg-cyber-danger' : 'bg-cyber-primary'
          )}></div>
          <div className="text-[10px] text-gray-500 font-mono mb-1">{event.time}</div>
          <div className={clsx(
            "text-xs font-bold",
            event.type === 'danger' ? 'text-cyber-danger' : 'text-cyber-primary'
          )}>{event.title}</div>
          <div className="text-[10px] text-gray-400 leading-tight mt-1">{event.desc}</div>
        </motion.div>
      ))}
      {events.length === 0 && <div className="text-gray-600 italic text-xs">Awaiting behavioral events...</div>}
    </div>
  </div>
);



function AlertsPage() {
  const [alerts, setAlerts] = useState([]);
  const [total, setTotal] = useState(0);
  const [limit, setLimit] = useState(25);
  const [offset, setOffset] = useState(0);
  const [filters, setFilters] = useState(() => {
    try {
      const v = localStorage.getItem('alerts_filters');
      return v ? JSON.parse(v) : { risk_level: '', status: '', search: '' };
    } catch { return { risk_level: '', status: '', search: '' }; }
  });
  const [loading, setLoading] = useState(false);
  const [summary, setSummary] = useState({ by_status: {}, by_risk: {}, total: 0 });
  const [selected, setSelected] = useState(new Set());
  const wsRef = useRef(null);

  const fetchSummary = async () => {
    try {
      const res = await fetchWithFallback(`${API_BASE}/alerts/summary`, { headers: authHeaders() });
      const data = await res.json();
      setSummary(data);
    } catch { /* ignore summary fetch error */ }
  };

  useEffect(() => {
    let active = true;
    const fetchListAndSummary = async () => {
      if (!active) return;
      
      const qs = new URLSearchParams();
      qs.set('limit', String(limit));
      qs.set('offset', String(offset));
      if (filters.risk_level) qs.set('risk_level', filters.risk_level);
      if (filters.status) qs.set('status', filters.status);
      if (filters.search) qs.set('search', filters.search);
      setLoading(true);

      try {
        const [listRes, summaryRes] = await Promise.all([
          fetchWithFallback(`${API_BASE}/alerts?${qs.toString()}`, { headers: authHeaders() }).then(r => r.json()),
          fetchWithFallback(`${API_BASE}/alerts/summary`, { headers: authHeaders() }).then(r => r.json())
        ]);
        if (active) {
            setAlerts(listRes.items || []);
            setTotal(listRes.total || 0);
            setSummary(summaryRes);
            localStorage.setItem('alerts_filters', JSON.stringify(filters));
        }
      } catch (err) {
        console.error("Failed to fetch alerts", err);
      } finally {
        if (active) setLoading(false);
      }
    };
    
    fetchListAndSummary();
    
    return () => { active = false; };
  }, [limit, offset, filters]);
  useEffect(() => {
    const connect = () => {
      const t = getToken();
      wsRef.current = new WebSocket(`${WS_BASE}/ws/alerts?token=${t}`);
      wsRef.current.onmessage = e => {
        try {
          const msg = JSON.parse(e.data);
          if (msg.type === 'alert' && msg.data) {
            setAlerts(prev => [msg.data, ...prev].slice(0, limit));
            setTotal(t => t + 1);
            fetchSummary();
          }
        } catch { /* ignore WS parse error */ }
      };
      wsRef.current.onclose = () => setTimeout(connect, 3000);
    };
    connect();
    return () => wsRef.current?.close();
  }, [limit]);
  const onAck = async (id) => {
    await fetch(`${API_BASE}/alerts/${id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json', ...authHeaders() }, body: JSON.stringify({ status: 'ACK' }) });
    setAlerts(prev => prev.map(a => a.id === id ? { ...a, status: 'ACK' } : a));
    fetchSummary();
  };
  const onResolve = async (id) => {
    await fetch(`${API_BASE}/alerts/${id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json', ...authHeaders() }, body: JSON.stringify({ status: 'RESOLVED' }) });
    setAlerts(prev => prev.map(a => a.id === id ? { ...a, status: 'RESOLVED' } : a));
    fetchSummary();
  };
  const riskBadge = (risk) => clsx(
    'px-2 py-0.5 rounded text-[10px] font-bold',
    risk === 'Critical' ? 'bg-cyber-danger/20 text-cyber-danger border border-cyber-danger/40' :
      risk === 'High' ? 'bg-cyber-danger/10 text-cyber-danger border border-cyber-danger/30' :
        risk === 'Medium' ? 'bg-cyber-warning/10 text-cyber-warning border border-cyber-warning/30' :
          'bg-cyber-primary/10 text-cyber-primary border border-cyber-primary/30'
  );
  const statusBadge = (s) => clsx(
    'px-2 py-0.5 rounded text-[10px] font-bold',
    s === 'RESOLVED' ? 'bg-cyber-primary/10 text-cyber-primary border border-cyber-primary/30' :
      s === 'ACK' ? 'bg-cyber-warning/10 text-cyber-warning border border-cyber-warning/30' :
        'bg-cyber-secondary/10 text-cyber-secondary border border-cyber-secondary/30'
  );
  const toggleSelect = (id) => {
    setSelected(prev => {
      const n = new Set(prev);
      if (n.has(id)) n.delete(id); else n.add(id);
      return n;
    });
  };
  const selectAllPage = () => {
    setSelected(prev => {
      const n = new Set(prev);
      alerts.forEach(a => n.add(a.id));
      return n;
    });
  };
  const clearSelection = () => setSelected(new Set());
  const bulk = async (status) => {
    if (selected.size === 0) return;
    const ids = Array.from(selected);
    await fetch(`${API_BASE}/alerts/bulk-update`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ids, status }) });
    setAlerts(prev => prev.map(a => selected.has(a.id) ? { ...a, status } : a));
    clearSelection();
    fetchSummary();
  };
  const exportCSV = () => {
    const cols = ['id', 'timestamp', 'process_name', 'process_id', 'risk_level', 'risk_score', 'status', 'mitre_technique'];
    const lines = [cols.join(',')].concat(alerts.map(a => cols.map(c => {
      const v = a[c] == null ? '' : String(c === 'timestamp' && a[c] ? new Date(a[c]).toISOString() : a[c]);
      return `"${v.replace(/"/g, '""')}"`;
    }).join(',')));
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'alerts.csv';
    a.click();
    URL.revokeObjectURL(url);
  };
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
        <StatCard title="Total Alerts" value={summary.total || 0} icon={Server} color="cyber-secondary" />
        <StatCard title="Open" value={(summary.by_status && summary.by_status.OPEN) || 0} icon={AlertTriangle} color="cyber-warning" />
        <StatCard title="Acknowledged" value={(summary.by_status && summary.by_status.ACK) || 0} icon={Lock} color="cyber-warning" />
        <StatCard title="Resolved" value={(summary.by_status && summary.by_status.RESOLVED) || 0} icon={Unlock} color="cyber-primary" />
      </div>
      <div className="glass-panel p-4">
        <div className="grid grid-cols-2 md:grid-cols-6 gap-2">
          <input value={filters.search} onChange={e => { setOffset(0); setFilters(f => ({ ...f, search: e.target.value })) }} placeholder="Search process or PID" className="bg-cyber-panel border border-cyber-border rounded px-3 py-2 text-sm outline-none focus:border-cyber-primary col-span-2 md:col-span-2" />
          <select value={filters.risk_level} onChange={e => { setOffset(0); setFilters(f => ({ ...f, risk_level: e.target.value })) }} className="bg-cyber-panel border border-cyber-border rounded px-3 py-2 text-sm outline-none focus:border-cyber-primary">
            <option value="">All Risk</option>
            <option value="Low">Low</option>
            <option value="Medium">Medium</option>
            <option value="High">High</option>
            <option value="Critical">Critical</option>
          </select>
          <select value={filters.status} onChange={e => { setOffset(0); setFilters(f => ({ ...f, status: e.target.value })) }} className="bg-cyber-panel border border-cyber-border rounded px-3 py-2 text-sm outline-none focus:border-cyber-primary">
            <option value="">All Status</option>
            <option value="OPEN">OPEN</option>
            <option value="ACK">ACK</option>
            <option value="RESOLVED">RESOLVED</option>
          </select>
          <select value={limit} onChange={e => { setOffset(0); setLimit(parseInt(e.target.value, 10)); }} className="bg-cyber-panel border border-cyber-border rounded px-3 py-2 text-sm outline-none focus:border-cyber-primary">
            <option value="10">10</option>
            <option value="25">25</option>
            <option value="50">50</option>
          </select>
          <div className="flex gap-2">
            <button onClick={selectAllPage} className="px-3 py-2 bg-cyber-panel border border-cyber-border rounded text-sm hover:border-cyber-primary">Select Page</button>
            <button onClick={clearSelection} className="px-3 py-2 bg-cyber-panel border border-cyber-border rounded text-sm hover:border-cyber-primary">Clear</button>
          </div>
        </div>
        <div className="flex items-center gap-2 mt-3">
          <button onClick={() => bulk('ACK')} className="px-3 py-2 border border-cyber-warning text-cyber-warning rounded hover:bg-cyber-warning/10">Bulk Ack</button>
          <button onClick={() => bulk('RESOLVED')} className="px-3 py-2 border border-cyber-primary text-cyber-primary rounded hover:bg-cyber-primary/10">Bulk Resolve</button>
          <button onClick={exportCSV} className="ml-auto px-3 py-2 bg-cyber-panel border border-cyber-border rounded text-sm hover:border-cyber-primary">Export CSV</button>
        </div>
      </div>
      <div className="glass-panel p-0 overflow-hidden">
        <div className="overflow-auto" style={{ maxHeight: '60vh' }}>
          <table className="min-w-full text-xs">
            <thead className="sticky top-0 bg-cyber-panel/80 backdrop-blur-md">
              <tr className="text-left text-gray-400">
                <th className="px-3 py-2 border-b border-cyber-border">Sel</th>
                <th className="px-3 py-2 border-b border-cyber-border">Time</th>
                <th className="px-3 py-2 border-b border-cyber-border">Process</th>
                <th className="px-3 py-2 border-b border-cyber-border">PID</th>
                <th className="px-3 py-2 border-b border-cyber-border">Risk</th>
                <th className="px-3 py-2 border-b border-cyber-border">Score</th>
                <th className="px-3 py-2 border-b border-cyber-border">Status</th>
                <th className="px-3 py-2 border-b border-cyber-border">MITRE</th>
                <th className="px-3 py-2 border-b border-cyber-border">Actions</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map(a => (
                <tr key={a.id} className="border-b border-cyber-border/60 hover:bg-cyber-panel/40">
                  <td className="px-3 py-2"><input type="checkbox" checked={selected.has(a.id)} onChange={() => toggleSelect(a.id)} /></td>
                  <td className="px-3 py-2 whitespace-nowrap">{a.timestamp ? new Date(a.timestamp).toLocaleString() : ''}</td>
                  <td className="px-3 py-2">{a.process_name}</td>
                  <td className="px-3 py-2">{a.process_id}</td>
                  <td className="px-3 py-2"><span className={riskBadge(a.risk_level)}>{a.risk_level}</span></td>
                  <td className="px-3 py-2">{Math.round(a.risk_score)}</td>
                  <td className="px-3 py-2"><span className={statusBadge(a.status)}>{a.status}</span></td>
                  <td className="px-3 py-2">{a.mitre_technique || '-'}</td>
                  <td className="px-3 py-2">
                    <div className="flex gap-2">
                      <button onClick={() => onAck(a.id)} className="px-2 py-1 border border-cyber-warning text-cyber-warning rounded hover:bg-cyber-warning/10">Ack</button>
                      <button onClick={() => onResolve(a.id)} className="px-2 py-1 border border-cyber-primary text-cyber-primary rounded hover:bg-cyber-primary/10">Resolve</button>
                    </div>
                  </td>
                </tr>
              ))}
              {alerts.length === 0 && (
                <tr><td colSpan="9" className="px-3 py-10 text-center text-gray-500">{loading ? 'Loading…' : 'No alerts'}</td></tr>
              )}
            </tbody>
          </table>
        </div>
        <div className="flex items-center justify-between p-3 border-t border-cyber-border">
          <div className="text-xs text-gray-500 font-mono">Showing {alerts.length} of {total}</div>
          <div className="flex gap-2">
            <button disabled={offset <= 0} onClick={() => setOffset(Math.max(0, offset - limit))} className={clsx('px-3 py-1 rounded border', offset <= 0 ? 'border-cyber-border text-gray-600' : 'border-cyber-primary text-cyber-primary hover:bg-cyber-primary/10')}>Prev</button>
            <button disabled={offset + limit >= total} onClick={() => setOffset(offset + limit)} className={clsx('px-3 py-1 rounded border', offset + limit >= total ? 'border-cyber-border text-gray-600' : 'border-cyber-primary text-cyber-primary hover:bg-cyber-primary/10')}>Next</button>
          </div>
        </div>
      </div>
    </div>
  );
}

const Printable = {
  export(title, sections) {
    const win = window.open('', '_blank');
    if (!win) return;
    const html = `
      <html>
        <head>
          <title>${title}</title>
          <style>
            body{font-family:Arial,sans-serif;background:#111;color:#fff;padding:24px}
            h1{font-size:20px;margin:0 0 12px}
            h2{font-size:16px;margin:16px 0 8px}
            pre,code{background:#1a1a1a;padding:12px;border-radius:6px;color:#0f0;white-space:pre-wrap}
            .sec{margin-bottom:16px}
            table{border-collapse:collapse;width:100%}
            td,th{border:1px solid #333;padding:6px;font-size:12px}
          </style>
        </head>
        <body>
          <h1>${title}</h1>
          ${sections.join('')}
        </body>
      </html>`;
    win.document.write(html);
    win.document.close();
    win.focus();
    setTimeout(() => win.print(), 300);
  }
};

function IncidentsPage({ onKill, onQuarantine, onRetrain }) {
  const onFalsePositive = async (id) => {
    if (!id) return;
    try {
      const r = await fetchWithFallback(`${API_BASE}/incidents/${id}/false-positive`, {
        method: 'POST',
        headers: authHeaders()
      });
      if (r.ok) {
        setIncidents(prev => prev.map(it => it.id === id ? { ...it, status: 'RESOLVED', severity: 'Low' } : it));
        if (selected?.id === id) setSelected({ ...selected, status: 'RESOLVED', severity: 'Low' });
      }
    } catch { /* ignore false positive error */ }
  };
  const [incidents, setIncidents] = useState([]);
  const [selected, setSelected] = useState(null);
  const [loading, setLoading] = useState(false);
  const [summary, setSummary] = useState({ total: 0 });
  const load = async () => {
    setLoading(true);
    try {
      const r = await fetchWithFallback(`${API_BASE}/incidents`, { headers: authHeaders() });
      if (r.ok) {
        const d = await r.json();
        setIncidents(d.items || []);
        setSummary({ total: d.total || (d.items ? d.items.length : 0) });
        if (!selected && d.items && d.items[0]) setSelected(d.items[0]);
      }
    } catch { /* ignore load error */ }
    setLoading(false);
  };

  useEffect(() => {
    let active = true;
    const loadData = () => {
      setLoading(true);
      fetchWithFallback(`${API_BASE}/incidents`, { headers: authHeaders() })
        .then(r => r.json())
        .then(d => { 
            if(active) {
                setIncidents(d.items || []); 
                setSummary({ total: d.total || (d.items ? d.items.length : 0) }); 
            }
        })
        .finally(() => { if(active) setLoading(false); });
    };
    loadData();
    return () => { active = false; };
  }, []);
  const exportReport = () => {
    const s = selected || {};
    const sections = [
      `<div class="sec"><h2>Incident</h2><table>
        <tr><th>ID</th><td>${s.id || ''}</td></tr>
        <tr><th>PID</th><td>${s.pid || ''}</td></tr>
        <tr><th>Process</th><td>${s.process_name || ''}</td></tr>
        <tr><th>Severity</th><td>${s.severity || ''}</td></tr>
        <tr><th>Status</th><td>${s.status || ''}</td></tr>
        <tr><th>Time</th><td>${s.timestamp || ''}</td></tr>
      </table></div>`
    ];
    Printable.export('Incident Report', sections);
  };
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
        <StatCard title="Incidents" value={summary.total} icon={AlertTriangle} color="cyber-danger" />
        <StatCard title="Selected PID" value={selected?.pid ?? '—'} icon={Terminal} color="cyber-secondary" />
        <StatCard title="Process" value={selected?.process_name || '—'} icon={Cpu} color="cyber-primary" />
        <StatCard title="Severity" value={selected?.severity || '—'} icon={Shield} color="cyber-warning" />
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="glass-panel p-4 lg:col-span-1">
          <div className="flex items-center justify-between mb-3">
            <div className="text-sm text-gray-400">Incidents</div>
            <button onClick={load} className="px-2 py-1 border border-cyber-border rounded text-xs hover:border-cyber-primary">Refresh</button>
          </div>
          <div className="space-y-2 max-h-[60vh] overflow-auto">
            {(incidents || []).map(it => (
              <div key={it.id} onClick={() => setSelected(it)} className={clsx('p-3 rounded border cursor-pointer', selected?.id === it.id ? 'border-cyber-primary bg-cyber-panel' : 'border-cyber-border hover:border-cyber-primary/50')}>
                <div className="text-xs font-bold">{it.process_name} <span className="text-gray-500">PID {it.pid}</span></div>
                <div className="text-[10px] text-gray-500">{new Date(it.timestamp).toLocaleString()}</div>
              </div>
            ))}
            {(!incidents || incidents.length === 0) && <div className="text-xs text-gray-500">{loading ? 'Loading…' : 'No incidents'}</div>}
          </div>
        </div>
        <div className="lg:col-span-2 grid grid-cols-1 md:grid-cols-2 gap-6">
          <ProcessTree3DPanel incident={selected} />
          <ThreatRadar scores={{ encryption: 0.9, entropy: 0.8, anomaly: 0.6, registry: 0.3, crypto: 0.7, spread: 0.5, shadow: 0.8 }} />
          <AttackSimulation incident={selected} />
          <MitrePanel incident={selected} />
          <FileHeatmap />
        </div>
      </div>
      <div className="glass-panel p-4 flex flex-wrap gap-2">
        <button disabled={!selected} onClick={() => onKill(selected?.pid)} className="px-3 py-2 border border-cyber-danger text-cyber-danger rounded text-sm hover:bg-cyber-danger/10">Kill Process</button>
        <button disabled={!selected} onClick={() => onQuarantine(selected?.pid)} className="px-3 py-2 border border-cyber-warning text-cyber-warning rounded text-sm hover:bg-cyber-warning/10">Quarantine Files</button>
        <button disabled={!selected} onClick={() => onFalsePositive(selected?.id)} className="px-3 py-2 border border-cyber-secondary text-cyber-secondary rounded text-sm hover:bg-cyber-secondary/10">Mark False Positive</button>
        <button disabled={!selected} onClick={exportReport} className="px-3 py-2 border border-cyber-border rounded text-sm hover:border-cyber-primary">Export Incident Report (PDF)</button>
        <button disabled={!selected} onClick={() => onRetrain(selected)} className="px-3 py-2 border border-cyber-primary text-cyber-primary rounded text-sm hover:bg-cyber-primary/10">Retrain on This Sample</button>
      </div>
    </div>
  );
}

function ModelPage() {
  const [uploadPath, setUploadPath] = useState('');
  const [target, setTarget] = useState('label');
  const [busy, setBusy] = useState(false);
  const [info, setInfo] = useState(null);
  const [featureImp, setFeatureImp] = useState({});
  const [prodMetrics, setProdMetrics] = useState(null);

  useEffect(() => {
    ensureToken().then(() => {
      fetchWithFallback(`${API_BASE}/feature-importance`, { headers: authHeaders() })
        .then(r => r.json())
        .then(d => setFeatureImp(d || {}))
        .catch(() => { });
      fetchWithFallback(`${API_BASE}/model_info`, { headers: authHeaders() })
        .then(r => r.json())
        .then(d => setInfo(d))
        .catch(() => { });
      fetchWithFallback(`${API_BASE}/model/performance`, { headers: authHeaders() })
        .then(r => r.json())
        .then(d => { if (!d.error) setProdMetrics(d); })
        .catch(() => { });
    });
  }, []);

  const upload = async (file) => {
    if (!file) return;
    const fd = new FormData();
    fd.append('file', file);
    setBusy(true);
    try {
      const url = `${API_BASE}/upload_dataset`;
      const r = await fetch(url, {
        method: 'POST',
        headers: authHeaders(),
        body: fd
      });

      const d = await r.json();
      if (!r.ok) {
        alert(`Upload failed: ${d.detail || 'Server error'}`);
        return;
      }

      setUploadPath(d.path || '');
      const list = JSON.parse(localStorage.getItem('datasets') || '[]');
      list.unshift({ name: file.name, path: d.path, uploaded_at: Date.now() });
      localStorage.setItem('datasets', JSON.stringify(list.slice(0, 50)));
      alert('Dataset uploaded successfully!');
    } catch (e) {
      console.error('Upload catch:', e);
      alert(`Network error during upload: ${e.message}. Check console for details.`);
    } finally { setBusy(false); }
  };
  const train = async (re = false) => {
    if (!uploadPath) return;
    setBusy(true);
    try {
      const body = JSON.stringify({ path: uploadPath, target });
      const url = `${API_BASE}/${re ? 'retrain' : 'train'}`;
      await fetchWithFallback(url, { method: 'POST', headers: { 'Content-Type': 'application/json', ...authHeaders() }, body });
      const mi = await fetchWithFallback(`${API_BASE}/model_info`, { headers: authHeaders() }).then(r => r.json());
      setInfo(mi);
      const fi = await fetchWithFallback(`${API_BASE}/feature-importance`, { headers: authHeaders() }).then(r => r.json());
      setFeatureImp(fi || {});
    } finally { setBusy(false); }
  };
  const downloadMetrics = () => {
    const data = prodMetrics || info;
    if (!data) return;
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = 'training_metrics.json'; a.click(); URL.revokeObjectURL(url);
  };

  // Parse metrics from info (legacy single-model)
  const metrics = (() => {
    if (!info?.metrics) return null;
    try { return typeof info.metrics === 'string' ? JSON.parse(info.metrics) : info.metrics; } catch { return null; }
  })();

  const rocData = Array.from({ length: 21 }, (_, i) => ({ fpr: i / 20, tpr: i / 20 }));
  const prData = Array.from({ length: 21 }, (_, i) => ({ recall: i / 20, precision: Math.max(0, 1 - (i / 20) / 2) }));
  const calibData = Array.from({ length: 11 }, (_, i) => ({ pred: i / 10, obs: i / 10 }));

  const modelCardColors = {
    behavioral: { accent: '#00ff9d', icon: Shield, gradient: 'from-emerald-500/10 to-transparent' },
    bodmas: { accent: '#00b8ff', icon: Cpu, gradient: 'from-cyan-500/10 to-transparent' },
    ember: { accent: '#ffbe0b', icon: Zap, gradient: 'from-yellow-500/10 to-transparent' },
  };

  const fmtPct = (v) => v != null ? `${(v * 100).toFixed(1)}%` : '—';

  return (
    <div className="space-y-6">
      <HoloPageHeader icon={Cpu} title="ML Model Lab" subtitle="Multi-Model Ensemble Detection Pipeline" color="#00b8ff" />

      {/* ── Production Models Scorecard ── */}
      {prodMetrics && (
        <>
          {/* Pipeline Summary */}
          {prodMetrics.pipeline && (
            <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="holo-card holo-shimmer p-4 flex flex-wrap items-center gap-6 relative">
              <ParticleField count={6} color="rgba(0,184,255,0.15)" />
              <div className="flex items-center gap-2">
                <div className="w-2 h-2 rounded-full bg-cyber-primary shadow-[0_0_8px_#00ff9d] animate-pulse" />
                <span className="text-xs font-medium text-cyber-primary">Production Pipeline Active</span>
              </div>
              <div className="flex items-center gap-4 text-[10px] text-gray-400 font-mono">
                <span>Models: <span className="text-white font-bold">3</span></span>
                <span>Training Time: <span className="text-white font-bold">{prodMetrics.pipeline.total_time_seconds}s</span></span>
                <span>Completed: <span className="text-white font-bold">{new Date(prodMetrics.pipeline.completed_at).toLocaleString()}</span></span>
              </div>
            </motion.div>
          )}

          {/* 3-Model Cards */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {['behavioral', 'bodmas', 'ember'].map((key, idx) => {
              const m = prodMetrics[key];
              if (!m) return null;
              const cfg = modelCardColors[key];
              const MetricBar = ({ label, value, color }) => (
                <div className="space-y-1">
                  <div className="flex justify-between">
                    <span className="text-[10px] text-gray-500 uppercase tracking-wider">{label}</span>
                    <span className="text-[10px] font-bold" style={{ color }}>{fmtPct(value)}</span>
                  </div>
                  <div className="h-1.5 bg-cyber-border rounded-full overflow-hidden">
                    <motion.div
                      initial={{ width: 0 }}
                      animate={{ width: `${(value || 0) * 100}%` }}
                      transition={{ duration: 1, delay: idx * 0.2 }}
                      className="h-full rounded-full"
                      style={{ background: color, boxShadow: `0 0 8px ${color}60` }}
                    />
                  </div>
                </div>
              );
              return (
                <motion.div
                  key={key}
                  initial={{ opacity: 0, y: 20 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ delay: idx * 0.15 }}
                  className="holo-card scan-line p-6 relative overflow-hidden"
                >
                  <div className="absolute top-0 right-0 w-32 h-32 rounded-full blur-3xl opacity-20" style={{ background: cfg.accent }} />
                  <div className="flex items-center gap-3 mb-5">
                    <div className="w-10 h-10 rounded-xl flex items-center justify-center" style={{ background: `${cfg.accent}15`, border: `1px solid ${cfg.accent}30` }}>
                      <cfg.icon size={20} style={{ color: cfg.accent }} />
                    </div>
                    <div>
                      <div className="text-sm font-bold">{m.name || key}</div>
                      <div className="text-[10px] text-gray-500 font-mono">{m.dataset || '—'}</div>
                    </div>
                  </div>
                  {/* Key score */}
                  {m.accuracy != null && (
                    <div className="text-center mb-5">
                      <div className="text-3xl font-black tabular-nums" style={{ color: cfg.accent, textShadow: `0 0 30px ${cfg.accent}40` }}>
                        {fmtPct(m.accuracy)}
                      </div>
                      <div className="text-[10px] text-gray-500 uppercase tracking-widest mt-1">Accuracy</div>
                    </div>
                  )}
                  {m.status === 'pre-trained' && (
                    <div className="text-center mb-5">
                      <div className="text-xl font-black" style={{ color: cfg.accent }}>Pre-Trained</div>
                      <div className="text-[10px] text-gray-500 font-mono mt-1">{m.model_size_mb} MB · {m.n_estimators} trees · {m.n_features} features</div>
                    </div>
                  )}
                  {/* Metric bars */}
                  <div className="space-y-3">
                    {m.precision != null && <MetricBar label="Precision" value={m.precision} color={cfg.accent} />}
                    {m.recall != null && <MetricBar label="Recall" value={m.recall} color={cfg.accent} />}
                    {m.f1_score != null && <MetricBar label="F1 Score" value={m.f1_score} color={cfg.accent} />}
                    {m.roc_auc != null && <MetricBar label="ROC-AUC" value={m.roc_auc} color={cfg.accent} />}
                  </div>
                  {/* Meta footer */}
                  <div className="flex flex-wrap gap-2 mt-4 pt-3 border-t border-cyber-border/40">
                    {m.samples && <span className="text-[9px] bg-cyber-dark/60 text-gray-400 px-2 py-0.5 rounded font-mono">{m.samples.toLocaleString()} samples</span>}
                    {m.features && <span className="text-[9px] bg-cyber-dark/60 text-gray-400 px-2 py-0.5 rounded font-mono">{m.features.toLocaleString()} features</span>}
                    {m.train_time_seconds && <span className="text-[9px] bg-cyber-dark/60 text-gray-400 px-2 py-0.5 rounded font-mono">{m.train_time_seconds}s training</span>}
                  </div>
                </motion.div>
              );
            })}
          </div>

          {/* BODMAS Malware Categories */}
          {prodMetrics.bodmas?.categories && (
            <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.5 }} className="holo-card holo-shimmer p-6 relative">
              <ParticleField count={5} color="rgba(0,184,255,0.1)" />
              <div className="flex items-center gap-2 mb-4">
                <Shield size={16} className="text-cyber-primary" />
                <span className="text-sm font-medium">Malware Classification Categories</span>
                <span className="text-[10px] text-gray-500 ml-auto font-mono">BODMAS Multi-Class · {prodMetrics.bodmas.categories.length} classes · Categorizer Acc: {fmtPct(prodMetrics.bodmas.categorizer_accuracy)}</span>
              </div>
              <div className="flex flex-wrap gap-2">
                {prodMetrics.bodmas.categories.map((cat, i) => {
                  const catColors = {
                    ransomware: '#ff0055', trojan: '#ff6b35', worm: '#ffbe0b', backdoor: '#9d4edd',
                    rootkit: '#e63946', virus: '#ff006e', exploit: '#fb5607', dropper: '#8338ec',
                    cryptominer: '#06d6a0', downloader: '#118ab2', informationstealer: '#ef476f',
                    'p2p-worm': '#ffd166', pua: '#73d2de', 'trojan-gamethief': '#ff9f1c',
                  };
                  const c = catColors[cat] || '#6c757d';
                  return (
                    <motion.span
                      key={cat}
                      initial={{ opacity: 0, scale: 0.8 }}
                      animate={{ opacity: 1, scale: 1 }}
                      transition={{ delay: 0.6 + i * 0.03 }}
                      className="px-3 py-1.5 rounded-lg text-xs font-bold uppercase tracking-wider border"
                      style={{ color: c, background: `${c}10`, borderColor: `${c}30`, textShadow: `0 0 12px ${c}30` }}
                    >
                      {cat}
                    </motion.span>
                  );
                })}
              </div>
            </motion.div>
          )}
        </>
      )}

      {/* ── Training Lab Card (custom re-training) ── */}
      <div className="holo-card holo-shimmer p-6 relative">
        <ParticleField count={8} color="rgba(0,184,255,0.2)" />
        <div className="flex items-center gap-2 mb-4">
          <Zap size={16} className="text-cyber-primary" />
          <span className="text-sm font-medium">Custom Training Lab</span>
          {busy && <span className="text-[10px] text-cyber-warning ml-auto animate-pulse">Training in progress…</span>}
        </div>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div className="md:col-span-1">
            <label className="text-[10px] text-gray-500 uppercase mb-1 block">Upload Dataset</label>
            <div
              className="border border-dashed border-cyber-border rounded-lg p-3 text-center cursor-pointer hover:border-cyber-primary/50 transition-all"
              onClick={() => document.getElementById('ml-file-input').click()}
            >
              <Upload size={18} className="text-gray-500 mx-auto mb-1" />
              <span className="text-[10px] text-gray-500">Click to upload CSV</span>
              <input id="ml-file-input" type="file" accept=".csv" onChange={e => e.target.files && e.target.files[0] && upload(e.target.files[0])} className="hidden" />
            </div>
          </div>
          <div className="md:col-span-1">
            <label className="text-[10px] text-gray-500 uppercase mb-1 block">Dataset Path</label>
            <input value={uploadPath} readOnly placeholder="No dataset uploaded" className="w-full bg-cyber-dark border border-cyber-border rounded-lg px-3 py-2.5 text-xs font-mono outline-none focus:border-cyber-primary" />
          </div>
          <div className="md:col-span-1">
            <label className="text-[10px] text-gray-500 uppercase mb-1 block">Target Column</label>
            <input value={target} onChange={e => setTarget(e.target.value)} placeholder="label" className="w-full bg-cyber-dark border border-cyber-border rounded-lg px-3 py-2.5 text-xs font-mono outline-none focus:border-cyber-primary" />
          </div>
          <div className="md:col-span-1 flex flex-col gap-2 justify-end">
            <button onClick={() => train(false)} disabled={!uploadPath || busy} className={clsx('flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-xs font-medium transition-all', !uploadPath || busy ? 'bg-cyber-panel border border-cyber-border text-gray-600' : 'bg-cyber-primary/10 border border-cyber-primary text-cyber-primary hover:bg-cyber-primary/20')}>
              <Zap size={12} />Train Model
            </button>
            <button onClick={() => train(true)} disabled={!uploadPath || busy} className={clsx('flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-xs font-medium transition-all', !uploadPath || busy ? 'bg-cyber-panel border border-cyber-border text-gray-600' : 'bg-cyber-secondary/10 border border-cyber-secondary text-cyber-secondary hover:bg-cyber-secondary/20')}>
              <Activity size={12} />Retrain
            </button>
          </div>
        </div>
      </div>
      {/* Performance Scorecard (legacy single-model) */}
      {metrics && !prodMetrics && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {[
            { label: 'Accuracy', value: metrics.accuracy != null ? `${(metrics.accuracy * 100).toFixed(1)}%` : '—', color: '#00ff9d' },
            { label: 'Precision', value: metrics.precision != null ? `${(metrics.precision * 100).toFixed(1)}%` : '—', color: '#00b8ff' },
            { label: 'Recall', value: metrics.recall != null ? `${(metrics.recall * 100).toFixed(1)}%` : '—', color: '#ffbe0b' },
            { label: 'F1 Score', value: metrics.f1 != null ? `${(metrics.f1 * 100).toFixed(1)}%` : '—', color: '#ff0055' },
          ].map((m, i) => (
            <motion.div key={i} className="holo-card p-4 text-center" initial={{ opacity: 0, scale: 0.9 }} animate={{ opacity: 1, scale: 1 }} transition={{ delay: i * 0.1 }}>
              <div className="text-[10px] text-gray-500 uppercase tracking-wider mb-1">{m.label}</div>
              <div className="text-xl font-black" style={{ color: m.color, textShadow: `0 0 20px ${m.color}40` }}>{m.value}</div>
            </motion.div>
          ))}
        </div>
      )}
      {/* Charts Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="holo-card scan-line p-6 h-[280px]">
          <div className="flex items-center gap-2 mb-3">
            <Activity size={14} className="text-cyber-primary" />
            <span className="text-sm font-medium">ROC Curve</span>
            <span className="text-[10px] text-gray-500 ml-auto font-mono">AUC Score</span>
          </div>
          <ResponsiveContainer width="100%" height="85%">
            <AreaChart data={rocData}>
              <defs>
                <linearGradient id="rocGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#00ff9d" stopOpacity={0.2} />
                  <stop offset="95%" stopColor="#00ff9d" stopOpacity={0} />
                </linearGradient>
              </defs>
              <XAxis dataKey="fpr" stroke="#333" tick={{ fill: '#666', fontSize: 10 }} />
              <YAxis stroke="#333" tick={{ fill: '#666', fontSize: 10 }} />
              <Tooltip contentStyle={{ background: '#0a0e1a', border: '1px solid #1e293b', borderRadius: '8px', fontSize: 11 }} />
              <Area type="monotone" dataKey="tpr" stroke="#00ff9d" fill="url(#rocGrad)" strokeWidth={2} dot={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
        <div className="holo-card scan-line p-6 h-[280px]">
          <div className="flex items-center gap-2 mb-3">
            <BarChart3 size={14} className="text-cyber-secondary" />
            <span className="text-sm font-medium">Precision / Recall</span>
          </div>
          <ResponsiveContainer width="100%" height="85%">
            <AreaChart data={prData}>
              <defs>
                <linearGradient id="prGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#00b8ff" stopOpacity={0.2} />
                  <stop offset="95%" stopColor="#00b8ff" stopOpacity={0} />
                </linearGradient>
              </defs>
              <XAxis dataKey="recall" stroke="#333" tick={{ fill: '#666', fontSize: 10 }} />
              <YAxis stroke="#333" tick={{ fill: '#666', fontSize: 10 }} />
              <Tooltip contentStyle={{ background: '#0a0e1a', border: '1px solid #1e293b', borderRadius: '8px', fontSize: 11 }} />
              <Area type="monotone" dataKey="precision" stroke="#00b8ff" fill="url(#prGrad)" strokeWidth={2} dot={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
        <div className="holo-card scan-line p-6 h-[280px]">
          <div className="flex items-center gap-2 mb-3">
            <Activity size={14} className="text-cyber-warning" />
            <span className="text-sm font-medium">Calibration Curve</span>
          </div>
          <ResponsiveContainer width="100%" height="85%">
            <LineChart data={calibData}>
              <XAxis dataKey="pred" stroke="#333" tick={{ fill: '#666', fontSize: 10 }} />
              <YAxis stroke="#333" tick={{ fill: '#666', fontSize: 10 }} />
              <Tooltip contentStyle={{ background: '#0a0e1a', border: '1px solid #1e293b', borderRadius: '8px', fontSize: 11 }} />
              <Line type="monotone" dataKey="obs" stroke="#ffbe0b" dot={false} strokeWidth={2} />
            </LineChart>
          </ResponsiveContainer>
        </div>
        <div className="holo-card holo-shimmer p-6 h-[280px]">
          <FeatureImportanceChart importances={Object.keys(featureImp).length > 0 ? featureImp : { file_entropy: 0.4, file_mod_rate: 0.25, crypto_api_usage: 0.2, registry_persistence: 0.15 }} />
        </div>
      </div>
      {/* Download */}
      <div className="holo-card p-4 flex items-center gap-3">
        <button onClick={downloadMetrics} disabled={!prodMetrics && !info} className={clsx('flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-medium transition-all', !prodMetrics && !info ? 'bg-cyber-panel border border-cyber-border text-gray-600' : 'bg-cyber-panel border border-cyber-border hover:border-cyber-primary text-gray-300')}>
          <FileText size={12} />Download Full Metrics (JSON)
        </button>
        {prodMetrics?.pipeline && <span className="text-[10px] text-gray-500 font-mono">Pipeline: 3 models | {prodMetrics.pipeline.total_time_seconds}s | {new Date(prodMetrics.pipeline.completed_at).toLocaleDateString()}</span>}
      </div>
    </div>
  );
}

function DatasetPage() {
  const [rows, setRows] = useState(() => { try { return JSON.parse(localStorage.getItem('datasets') || '[]'); } catch { return []; } });
  const [toolMsg, setToolMsg] = useState('');
  const [dragOver, setDragOver] = useState(false);
  const [localPath, setLocalPath] = useState('');
  const add = (rec) => { const n = [rec, ...rows].slice(0, 50); setRows(n); localStorage.setItem('datasets', JSON.stringify(n)); };

  const loadLocal = async () => {
    if (!localPath) return;
    try {
      const r = await fetch(`${API_BASE}/load_local_dataset`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ path: localPath })
      });
      const d = await r.json();
      if (!r.ok) { alert(d.detail || 'Failed to load local file'); return; }
      add({ name: localPath.split(/[\\/]/).pop(), path: d.path, uploaded_at: Date.now() });
      alert('Local dataset registered successfully!');
      setLocalPath('');
    } catch { alert('Connection error'); }
  };

  const onUpload = async (e) => {
    const f = e.target.files?.[0]; if (!f) return;
    const fd = new FormData(); fd.append('file', f);
    try {
      const url = `${API_BASE}/upload_dataset`;
      const r = await fetch(url, {
        method: 'POST',
        headers: authHeaders(),
        body: fd
      });
      const d = await r.json();
      if (!r.ok) {
        alert(`Upload failed: ${d.detail || 'Server error'}`);
        return;
      }
      add({ name: f.name, path: d.path, uploaded_at: Date.now() });
      alert('Dataset uploaded successfully!');
    } catch (err) {
      console.error('onUpload err:', err);
      alert(`Network error during upload: ${err.message}. If the file is very large, try the "Load from Local Path" option below.`);
    }
  };
  const handleDrop = async (e) => {
    e.preventDefault(); setDragOver(false);
    const f = e.dataTransfer.files?.[0]; if (f) {
      const fd = new FormData(); fd.append('file', f);
      try {
        const url = `${API_BASE}/upload_dataset`;
        const r = await fetch(url, {
          method: 'POST',
          headers: authHeaders(),
          body: fd
        });
        const d = await r.json();
        if (!r.ok) {
          alert(`Upload failed: ${d.detail || 'Server error'}`);
          return;
        }
        add({ name: f.name, path: d.path, uploaded_at: Date.now() });
        alert('Dataset uploaded successfully!');
      } catch (err) {
        console.error('handleDrop err:', err);
        alert(`Network error during upload: ${err.message}`);
      }
    }
  };
  const exportProcessed = (row) => {
    const blob = new Blob([JSON.stringify(row, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = 'processed_dataset.json'; a.click(); URL.revokeObjectURL(url);
  };
  const runTool = async (endpoint, label) => {
    const last = rows[0];
    if (!last || !last.path) { setToolMsg('Upload a dataset first'); return; }
    setToolMsg(`Running ${label}...`);
    try {
      const qs = new URLSearchParams({ path: last.path });
      const r = await fetchWithFallback(`${API_BASE}/dataset/${endpoint}?${qs.toString()}`, { method: 'POST', headers: authHeaders() });
      if (r.ok) {
        const d = await r.json();
        setToolMsg(`${label} complete!`);
        if (d.cleaned_path || d.balanced_path || d.synthetic_path) {
          add({ name: `${last.name} (${label})`, path: d.cleaned_path || d.balanced_path || d.synthetic_path, uploaded_at: Date.now() });
        }
      } else {
        setToolMsg(`${label} failed.`);
      }
    } catch { setToolMsg(`${label} failed.`); }
    setTimeout(() => setToolMsg(''), 3000);
  };
  const actions = [
    { label: 'Validate', icon: Shield, color: '#00ff9d', fn: () => runTool('validate', 'Validation') },
    { label: 'Clean', icon: Zap, color: '#00b8ff', fn: () => runTool('clean', 'Cleaning') },
    { label: 'Balance', icon: Activity, color: '#ffbe0b', fn: () => runTool('balance', 'Balancing') },
    { label: 'Synthetic', icon: Cpu, color: '#ff0055', fn: () => runTool('synthetic', 'Synthetic Gen') },
  ];
  return (
    <div className="space-y-6">
      <HoloPageHeader icon={Database} title="Dataset Manager" subtitle="Upload, Validate & Preprocess Training Data" color="#00ff9d" />
      {/* Upload Zone + Actions */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-1 space-y-4">
          <div
            className={clsx('glass-panel p-6 border-dashed transition-all cursor-pointer flex flex-col items-center justify-center gap-3', dragOver ? 'border-cyber-primary bg-cyber-primary/5' : 'border-cyber-border hover:border-cyber-primary/50')}
            onDragOver={e => { e.preventDefault(); setDragOver(true); }}
            onDragLeave={() => setDragOver(false)}
            onDrop={handleDrop}
            onClick={() => document.getElementById('ds-file-input').click()}
          >
            <div className="w-14 h-14 rounded-xl bg-cyber-primary/10 border border-cyber-primary/20 flex items-center justify-center">
              <Upload size={24} className="text-cyber-primary" />
            </div>
            <div className="text-sm font-medium text-center">Drop CSV here or click to upload</div>
            <div className="text-[10px] text-gray-500">Supports .csv files up to 100MB</div>
            <input id="ds-file-input" type="file" accept=".csv" onChange={onUpload} className="hidden" />
          </div>

          <div className="glass-panel p-4 space-y-3">
            <div className="text-[10px] text-gray-500 uppercase flex items-center gap-1 font-bold">
              <Shield size={10} /> Load from Local Path (Fallback)
            </div>
            <div className="flex gap-2">
              <input
                value={localPath}
                onChange={e => setLocalPath(e.target.value)}
                placeholder="C:\Path\To\Dataset.csv"
                className="flex-1 bg-cyber-dark border border-cyber-border rounded px-3 py-1.5 text-[11px] font-mono outline-none focus:border-cyber-primary"
              />
              <button
                onClick={loadLocal}
                className="px-3 py-1.5 bg-cyber-primary/10 border border-cyber-primary text-cyber-primary rounded text-[11px] hover:bg-cyber-primary/20 transition-all"
              >
                Load
              </button>
            </div>
            <p className="text-[9px] text-gray-500 leading-tight">If network upload fails for large files, paste the full local path above to load it directly from the server's disk.</p>
          </div>
        </div>
        <div className="lg:col-span-2 holo-card holo-shimmer p-6 relative">
          <div className="text-sm font-medium mb-4 flex items-center gap-2">
            <Zap size={14} className="text-cyber-secondary" />Data Processing Tools
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            {actions.map((a, i) => (
              <button key={i} onClick={a.fn} className="flex flex-col items-center gap-2 p-4 rounded-lg border border-cyber-border bg-cyber-dark/30 hover:border-cyber-primary/50 transition-all group">
                <div className="w-10 h-10 rounded-lg flex items-center justify-center transition-all" style={{ background: `${a.color}10`, border: `1px solid ${a.color}30` }}>
                  <a.icon size={18} style={{ color: a.color }} />
                </div>
                <span className="text-xs font-medium text-gray-400 group-hover:text-gray-200 transition-colors">{a.label}</span>
              </button>
            ))}
          </div>
          {toolMsg && <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="text-xs text-cyber-warning mt-3 flex items-center gap-1"><AlertTriangle size={12} />{toolMsg}</motion.div>}
        </div>
      </div>
      {/* Dataset Table */}
      <div className="glass-panel p-0 overflow-hidden">
        <div className="px-6 py-3 border-b border-cyber-border flex items-center gap-2">
          <FileText size={14} className="text-gray-400" />
          <span className="text-sm font-medium">Uploaded Datasets</span>
          <span className="text-[10px] text-gray-500 ml-auto font-mono">{rows.length} datasets</span>
        </div>
        <div className="overflow-auto" style={{ maxHeight: '50vh' }}>
          <table className="min-w-full text-xs">
            <thead className="sticky top-0 bg-cyber-panel/80 backdrop-blur-md">
              <tr className="text-left text-gray-400">
                <th className="px-4 py-3 border-b border-cyber-border">Dataset Name</th>
                <th className="px-4 py-3 border-b border-cyber-border">Path</th>
                <th className="px-4 py-3 border-b border-cyber-border">Samples</th>
                <th className="px-4 py-3 border-b border-cyber-border">Ransomware %</th>
                <th className="px-4 py-3 border-b border-cyber-border">Last Updated</th>
                <th className="px-4 py-3 border-b border-cyber-border">Validation</th>
                <th className="px-4 py-3 border-b border-cyber-border">Actions</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r, i) => (
                <tr key={i} className="border-b border-cyber-border/40 hover:bg-cyber-panel/30 transition-colors">
                  <td className="px-4 py-3 font-medium">{r.name}</td>
                  <td className="px-4 py-3 truncate max-w-[200px] text-gray-500 font-mono" title={r.path}>{r.path}</td>
                  <td className="px-4 py-3 text-gray-500">—</td>
                  <td className="px-4 py-3 text-gray-500">—</td>
                  <td className="px-4 py-3 whitespace-nowrap text-gray-500">{new Date(r.uploaded_at).toLocaleString()}</td>
                  <td className="px-4 py-3"><span className="px-2 py-0.5 rounded text-[10px] bg-gray-700/50 text-gray-400">Pending</span></td>
                  <td className="px-4 py-3">
                    <button onClick={() => exportProcessed(r)} className="flex items-center gap-1 px-3 py-1 border border-cyber-border rounded text-[10px] hover:border-cyber-primary transition-colors">
                      <FileText size={10} />Export
                    </button>
                  </td>
                </tr>
              ))}
              {rows.length === 0 && (
                <tr><td colSpan="7" className="px-4 py-16 text-center">
                  <div className="flex flex-col items-center gap-3">
                    <Database size={36} className="text-gray-700" />
                    <div className="text-sm text-gray-600">No datasets uploaded</div>
                    <div className="text-[10px] text-gray-700">Upload a CSV file to get started with model training</div>
                  </div>
                </td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

function DriftPage() {
  const [items, setItems] = useState([]);
  const [rec, setRec] = useState('Stable');
  useEffect(() => {
    fetchWithFallback(`${API_BASE}/drift_status`, { headers: authHeaders() })
      .then(r => r.json())
      .then(d => { const it = d.items || []; setItems(it); const drifted = it.some(x => x.drifted); setRec(drifted ? 'Retrain Recommended' : 'Stable'); })
      .catch(() => { });
  }, []);
  const trend = items.slice().reverse().map((x, i) => ({ i, v: x.drifted ? 1 : 0, name: x.feature || `F${i}` }));
  const driftedCount = items.filter(x => x.drifted).length;
  const exportReport = () => {
    const sections = [`<div class="sec"><h2>Drift Items (${items.length})</h2><pre>${JSON.stringify(items, null, 2)}</pre></div>`];
    Printable.export('Drift Report', sections);
  };
  const forceRetrain = async () => {
    try {
      const mi = await fetchWithFallback(`${API_BASE}/model_info`, { headers: authHeaders() }).then(r => r.json());
      if (!mi?.path) return;
      await fetchWithFallback(`${API_BASE}/retrain`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ path: mi.path, target: 'label' })
      });
      alert('Retrain triggered!');
    } catch { /* ignore retrain error */ }
  };
  return (
    <div className="space-y-6">
      <HoloPageHeader icon={Activity} title="Model Drift" subtitle="Feature Distribution Monitoring & PSI/KS Analysis" color="#ffbe0b" />
      {/* Stat cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <StatCard title="PSI/KS Drifted" value={driftedCount} icon={AlertTriangle} color="cyber-danger" />
        <StatCard title="Features Monitored" value={items.length} icon={Database} color="cyber-primary" />
        <StatCard title="Recommendation" value={rec} icon={History} color="cyber-warning" />
      </div>
      {/* Charts + Table */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="holo-card scan-line hex-pattern p-6 h-[320px] relative">
          <ParticleField count={10} color="rgba(255,0,85,0.2)" />
          <div className="flex items-center gap-2 mb-4">
            <Activity size={16} className="text-cyber-danger" />
            <span className="text-sm font-medium">Drift Trend Timeline</span>
            <span className="text-[10px] text-gray-500 ml-auto font-mono">{driftedCount} features drifted</span>
          </div>
          <ResponsiveContainer width="100%" height="85%">
            <AreaChart data={trend}>
              <defs>
                <linearGradient id="driftGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#ff0055" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="#ff0055" stopOpacity={0} />
                </linearGradient>
              </defs>
              <XAxis dataKey="name" stroke="#333" tick={{ fill: '#666', fontSize: 9 }} />
              <YAxis stroke="#333" domain={[0, 1]} tick={{ fill: '#666', fontSize: 10 }} />
              <Tooltip contentStyle={{ background: '#0a0e1a', border: '1px solid #1e293b', borderRadius: '8px', fontSize: 11 }} />
              <Area type="stepAfter" dataKey="v" stroke="#ff0055" fill="url(#driftGrad)" strokeWidth={2} dot={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
        <div className="holo-card holo-shimmer p-6 overflow-auto" style={{ maxHeight: 320 }}>
          <div className="flex items-center gap-2 mb-4">
            <Database size={16} className="text-cyber-primary" />
            <span className="text-sm font-medium">Feature Drift Table</span>
          </div>
          {items.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12">
              <Database size={32} className="text-gray-700 mb-3" />
              <div className="text-xs text-gray-600">No drift data available</div>
              <div className="text-[10px] text-gray-700 mt-1">Start monitoring to detect feature distribution changes</div>
            </div>
          ) : (
            <div className="space-y-2">
              {items.map((x, i) => (
                <div key={i} className={clsx('flex items-center gap-3 p-2.5 rounded-lg border transition-all', x.drifted ? 'bg-cyber-danger/5 border-cyber-danger/20' : 'bg-cyber-dark/30 border-cyber-border/40')}>
                  <div className={clsx('w-2 h-2 rounded-full', x.drifted ? 'bg-cyber-danger shadow-[0_0_6px_#ff0055]' : 'bg-cyber-primary')} />
                  <span className="text-xs font-medium flex-1">{x.feature}</span>
                  <span className={clsx('text-[10px] font-bold px-2 py-0.5 rounded', x.drifted ? 'bg-cyber-danger/15 text-cyber-danger' : 'bg-cyber-primary/15 text-cyber-primary')}>
                    {x.drifted ? 'DRIFTED' : 'STABLE'}
                  </span>
                  <span className="text-[10px] text-gray-500 font-mono w-16 text-right">{typeof x.p_value === 'number' ? x.p_value.toFixed(4) : x.p_value}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
      {/* Actions */}
      <div className="holo-card p-4 flex gap-3">
        <button onClick={forceRetrain} className="cyber-btn flex items-center gap-2 px-4 py-2 bg-cyber-secondary/10 border border-cyber-secondary text-cyber-secondary rounded-lg text-xs hover:bg-cyber-secondary/20 transition-all">
          <Zap size={12} />Force Retrain
        </button>
        <button onClick={exportReport} className="cyber-btn flex items-center gap-2 px-4 py-2 bg-cyber-panel border border-cyber-border rounded-lg text-xs hover:border-cyber-primary transition-all">
          <FileText size={12} />Export Drift Report
        </button>
      </div>
    </div>
  );
}

function SettingsPage() {
  const [tab, setTab] = useState('system');
  const [risk, setRisk] = useState(() => { try { return parseInt(localStorage.getItem('risk_threshold') || '70', 10); } catch { return 70; } });
  const [weights, setWeights] = useState({ ensemble: 0.6, static: 0.2, anomaly: 0.2 });
  const [sysInfo, setSysInfo] = useState(null);
  const [saveMsg, setSaveMsg] = useState('');
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    ensureToken().then(() => {
      fetchWithFallback(`${API_BASE}/fusion/weights`, { headers: authHeaders() })
        .then(r => r.json()).then(d => { if (d.weights) setWeights(d.weights); }).catch(() => { });

      fetchWithFallback(`${API_BASE}/system/info`)
        .then(r => r.json()).then(d => setSysInfo(d)).catch(() => { });
    });
  }, []);
  const promoteAndSave = async () => {
    setSaving(true);
    localStorage.setItem('risk_threshold', String(risk));
    try {
      await fetchWithFallback(`${API_BASE}/admin/promote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ username: 'admin', role: 'ADMIN' })
      });
    } catch { /* ignore promotion error */ }
    const r = await fetchWithFallback(`${API_BASE}/fusion/weights`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...authHeaders() },
      body: JSON.stringify(weights)
    });
    if (r.ok) { setSaveMsg('Settings saved!'); } else { setSaveMsg('Save failed — check permissions.'); }
    setSaving(false);
    setTimeout(() => setSaveMsg(''), 3000);
  };
  const riskColor = risk > 80 ? '#ff0055' : risk > 50 ? '#ffbe0b' : '#00ff9d';
  const weightTotal = (weights.ensemble + weights.static + weights.anomaly).toFixed(2);
  const tabs = [
    { id: 'engine', label: 'Detection Engine', icon: Shield },
    { id: 'fusion', label: 'Fusion Weights', icon: Activity },
    { id: 'system', label: 'System Info', icon: Server },
  ];
  return (
    <div className="space-y-6">
      <HoloPageHeader icon={Settings} title="Configuration" subtitle="Engine Parameters & System Settings" color="#00ff9d" />
      {/* Tabs */}
      <div className="flex gap-1 holo-card rounded-lg p-1 w-fit">
        {tabs.map(t => (
          <button key={t.id} onClick={() => setTab(t.id)} className={clsx('cyber-btn flex items-center gap-2 px-4 py-2 rounded-md text-xs font-medium transition-all', tab === t.id ? 'bg-cyber-primary/15 text-cyber-primary border border-cyber-primary/30' : 'text-gray-500 hover:text-gray-300 border border-transparent')}>
            <t.icon size={14} />{t.label}
          </button>
        ))}
      </div>
      {/* Detection Engine Tab */}
      {tab === 'engine' && (
        <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="space-y-6">
          <div className="holo-card scan-line p-6 relative">
            <ParticleField count={6} color="rgba(0,255,157,0.15)" />
            <div className="flex items-center gap-2 mb-6">
              <Shield size={16} className="text-cyber-primary" />
              <span className="text-sm font-medium">Risk Threshold</span>
              <span className="text-[10px] text-gray-500 ml-auto font-mono">Files above this threshold trigger alerts</span>
            </div>
            <div className="space-y-4">
              <div className="flex items-center gap-6">
                <div className="flex-1 relative">
                  <div className="h-2 bg-cyber-border rounded-full overflow-hidden">
                    <div className="h-full rounded-full transition-all duration-300" style={{ width: `${risk}%`, background: `linear-gradient(90deg, #00ff9d, ${riskColor})`, boxShadow: `0 0 12px ${riskColor}40` }} />
                  </div>
                  <input type="range" min="0" max="100" value={risk} onChange={e => setRisk(parseInt(e.target.value, 10))} className="absolute inset-0 w-full opacity-0 cursor-pointer" style={{ height: '100%' }} />
                </div>
                <div className="text-2xl font-black tabular-nums min-w-[60px] text-right" style={{ color: riskColor }}>{risk}<span className="text-xs font-normal text-gray-500">%</span></div>
              </div>
              <div className="flex justify-between text-[10px] text-gray-600 font-mono">
                <span>0% — PERMISSIVE</span>
                <span>50% — BALANCED</span>
                <span>100% — AGGRESSIVE</span>
              </div>
            </div>
          </div>
          <div className="holo-card holo-shimmer p-6">
            <div className="flex items-center gap-2 mb-4">
              <Activity size={16} className="text-cyber-secondary" />
              <span className="text-sm font-medium">Detection Sensitivity Summary</span>
            </div>
            <div className="grid grid-cols-3 gap-4">
              {[
                { label: 'False Positive Rate', value: risk > 70 ? 'Low' : risk > 40 ? 'Medium' : 'High', color: risk > 70 ? '#00ff9d' : risk > 40 ? '#ffbe0b' : '#ff0055' },
                { label: 'Detection Coverage', value: risk > 70 ? 'Aggressive' : risk > 40 ? 'Balanced' : 'Relaxed', color: risk > 70 ? '#ff0055' : risk > 40 ? '#ffbe0b' : '#00ff9d' },
                { label: 'Alert Volume', value: risk > 70 ? 'High' : risk > 40 ? 'Normal' : 'Low', color: risk > 70 ? '#ff0055' : risk > 40 ? '#ffbe0b' : '#00ff9d' },
              ].map((m, i) => (
                <motion.div key={i} className="holo-card p-4 text-center" initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: i * 0.1 }}>
                  <div className="text-[10px] text-gray-500 uppercase tracking-wider mb-1">{m.label}</div>
                  <div className="text-sm font-bold" style={{ color: m.color, textShadow: `0 0 15px ${m.color}30` }}>{m.value}</div>
                </motion.div>
              ))}
            </div>
          </div>
        </motion.div>
      )}

      {/* System Info Tab */}
      {tab === 'system' && (
        <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="space-y-6">
          <div className="holo-card p-6 border-l-4 border-l-cyber-secondary relative">
            <div className="flex items-center gap-3 mb-6">
              <Server size={20} className="text-cyber-secondary" />
              <div className="text-sm font-bold">Production System Health</div>
            </div>
            {!sysInfo ? (
              <div className="text-gray-500 text-xs text-center py-4">Loading system data...</div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
                <div>
                  <div className="text-[10px] text-gray-500 uppercase">OS Environment</div>
                  <div className="text-lg font-mono text-white tracking-widest">{sysInfo.os || 'Unknown'}</div>
                </div>
                <div>
                  <div className="text-[10px] text-gray-500 uppercase">CPU Usage</div>
                  <div className="text-lg font-mono tracking-widest" style={{ color: sysInfo.cpu_usage > 80 ? '#ff0055' : '#00ff9d' }}>
                    {sysInfo.cpu_usage}%
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-gray-500 uppercase">Memory Load</div>
                  <div className="text-lg font-mono tracking-widest text-cyber-primary">
                    {sysInfo.memory ? `${sysInfo.memory.percent}%` : '—'}
                  </div>
                  <div className="text-[10px] text-gray-500 font-mono mt-1">
                    {sysInfo.memory ? `${(sysInfo.memory.used / 1024 ** 3).toFixed(1)} GB / ${(sysInfo.memory.total / 1024 ** 3).toFixed(1)} GB` : ''}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-gray-500 uppercase">Active Models</div>
                  <div className="text-xs font-mono mt-1 flex flex-col gap-1">
                    <span className={sysInfo.models?.ember_lgbm ? "text-cyber-primary" : "text-gray-600"}>[ {sysInfo.models?.ember_lgbm ? '✔' : ' '} ] EMBER LightGBM</span>
                    <span className={sysInfo.models?.behavioral ? "text-cyber-primary" : "text-gray-600"}>[ {sysInfo.models?.behavioral ? '✔' : ' '} ] Behavioral VM</span>
                  </div>
                </div>
              </div>
            )}
          </div>
        </motion.div>
      )}
      {/* Fusion Weights Tab */}
      {
        tab === 'fusion' && (
          <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="space-y-6">
            <div className="holo-card holo-shimmer p-6 relative">
              <ParticleField count={5} color="rgba(0,184,255,0.15)" />
              <div className="flex items-center gap-2 mb-6">
                <Activity size={16} className="text-cyber-primary" />
                <span className="text-sm font-medium">Fusion Weight Configuration</span>
                <span className={`text-[10px] ml-auto font-mono ${Math.abs(parseFloat(weightTotal) - 1) < 0.01 ? 'text-cyber-primary' : 'text-cyber-danger'}`}>
                  Total: {weightTotal} {Math.abs(parseFloat(weightTotal) - 1) < 0.01 ? '✓' : '(should equal 1.0)'}
                </span>
              </div>
              <div className="space-y-6">
                {[
                  { key: 'ensemble', label: 'Ensemble ML', desc: 'Random Forest + XGBoost combined prediction', color: '#00ff9d', icon: Cpu },
                  { key: 'static', label: 'Static Analysis', desc: 'PE header and signature-based detection', color: '#00b8ff', icon: FileText },
                  { key: 'anomaly', label: 'Anomaly Detection', desc: 'Behavioral anomaly scoring engine', color: '#ff0055', icon: Activity },
                ].map(w => (
                  <div key={w.key} className="bg-cyber-dark/40 rounded-lg border border-cyber-border p-4">
                    <div className="flex items-center gap-3 mb-3">
                      <div className="w-8 h-8 rounded-md flex items-center justify-center" style={{ background: `${w.color}15`, border: `1px solid ${w.color}40` }}>
                        <w.icon size={14} style={{ color: w.color }} />
                      </div>
                      <div className="flex-1">
                        <div className="text-xs font-medium">{w.label}</div>
                        <div className="text-[10px] text-gray-500">{w.desc}</div>
                      </div>
                      <input
                        type="number" step="0.05" min="0" max="1" value={weights[w.key]}
                        onChange={e => setWeights(prev => ({ ...prev, [w.key]: parseFloat(e.target.value) || 0 }))}
                        className="bg-cyber-dark border border-cyber-border rounded-md px-3 py-1.5 text-sm w-20 text-center font-mono outline-none focus:border-cyber-primary"
                      />
                    </div>
                    <div className="h-1.5 bg-cyber-border rounded-full overflow-hidden">
                      <motion.div className="h-full rounded-full" animate={{ width: `${(weights[w.key] || 0) * 100}%` }} transition={{ duration: 0.3 }} style={{ background: w.color, boxShadow: `0 0 8px ${w.color}40` }} />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </motion.div>
        )
      }
      {/* System Info Tab */}
      {
        tab === 'system' && (
          <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="space-y-6">
            <div className="holo-card data-stream p-6 relative">
              <ParticleField count={4} color="rgba(0,255,157,0.1)" />
              <div className="flex items-center gap-2 mb-4">
                <Server size={16} className="text-cyber-primary" />
                <span className="text-sm font-medium">System Information</span>
              </div>
              <div className="grid grid-cols-2 gap-4">
                {[
                  { label: 'Build Version', value: 'V1.0.4-STABLE' },
                  { label: 'ML Engine', value: 'Random Forest + XGBoost' },
                  { label: 'API Backend', value: 'FastAPI + Uvicorn' },
                  { label: 'Database', value: 'SQLite (dev) / PostgreSQL (prod)' },
                  { label: 'Browser Session', value: new Date().toLocaleString() },
                  { label: 'Token Expiry', value: '60 minutes' },
                ].map((item, i) => (
                  <div key={i} className="flex justify-between items-center py-2 border-b border-cyber-border/40">
                    <span className="text-xs text-gray-500">{item.label}</span>
                    <span className="text-xs font-mono text-gray-300">{item.value}</span>
                  </div>
                ))}
              </div>
            </div>
          </motion.div>
        )
      }
      {/* Save Button */}
      <div className="flex items-center gap-4">
        <button onClick={promoteAndSave} disabled={saving} className={clsx('cyber-btn px-6 py-2.5 rounded-lg text-sm font-medium transition-all flex items-center gap-2', saving ? 'bg-cyber-primary/5 border border-cyber-primary/30 text-cyber-primary/50' : 'bg-cyber-primary/10 border border-cyber-primary text-cyber-primary hover:bg-cyber-primary/20 hover:shadow-[0_0_20px_rgba(0,255,157,0.15)]')}>
          <Shield size={14} />{saving ? 'Saving…' : 'Save All Settings'}
        </button>
        {saveMsg && (
          <motion.span initial={{ opacity: 0, x: -10 }} animate={{ opacity: 1, x: 0 }} className={`text-xs font-medium ${saveMsg.includes('failed') ? 'text-cyber-danger' : 'text-cyber-primary'}`}>
            {saveMsg.includes('failed') ? '✗' : '✓'} {saveMsg}
          </motion.span>
        )}
      </div>
    </div >
  );
}

function AnalyticsPage() {
  const [summary, setSummary] = useState({ total: 0, by_status: {}, by_risk: {} });
  const [trend, setTrend] = useState([]);
  useEffect(() => {
    fetchWithFallback(`${API_BASE}/alerts/summary`, { headers: authHeaders() }).then(r => r.json()).then(d => setSummary(d || {})).catch(() => { });
    fetchWithFallback(`${API_BASE}/events?limit=50`, { headers: authHeaders() }).then(r => r.json()).then(d => {
      const items = (d.items || []).slice().reverse().map((x, i) => ({ i, risk: (i % 10) * 10 }));
      setTrend(items);
    }).catch(() => { });
  }, []);
  const exportCSV = (type) => {
    const blob = new Blob([JSON.stringify({ summary, trend }, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = type === 'csv' ? 'analytics.json' : 'analytics.json'; a.click(); URL.revokeObjectURL(url);
  };
  const exportPDF = () => {
    const sections = [`<div class="sec"><h2>Summary</h2><pre>${JSON.stringify(summary, null, 2)}</pre></div>`, `<div class="sec"><h2>Trend</h2><pre>${JSON.stringify(trend, null, 2)}</pre></div>`];
    Printable.export('Analytics Report', sections);
  };
  const byRisk = summary.by_risk || {};
  const riskBreak = [
    { label: 'Critical', value: byRisk.Critical || 0, color: '#ff0055' },
    { label: 'High', value: byRisk.High || 0, color: '#ff6b35' },
    { label: 'Medium', value: byRisk.Medium || 0, color: '#ffbe0b' },
    { label: 'Low', value: byRisk.Low || 0, color: '#00ff9d' },
  ];
  const riskTotal = riskBreak.reduce((a, b) => a + b.value, 0) || 1;
  return (
    <div className="space-y-6">
      <HoloPageHeader icon={BarChart3} title="Analytics" subtitle="Threat Intelligence & Detection Metrics" color="#00b8ff" />
      {/* Stat cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
        <StatCard title="Total Alerts" value={summary.total || 0} icon={Server} color="cyber-secondary" />
        <StatCard title="Open" value={(summary.by_status || {}).OPEN || 0} icon={AlertTriangle} color="cyber-warning" />
        <StatCard title="Resolved" value={(summary.by_status || {}).RESOLVED || 0} icon={Unlock} color="cyber-primary" />
        <StatCard title="Acknowledged" value={(summary.by_status || {}).ACK || 0} icon={Lock} color="cyber-warning" />
      </div>
      {/* Charts grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Detection Trends — spans 2 cols */}
        <div className="lg:col-span-2 holo-card scan-line p-6 h-[320px] relative">
          <ParticleField count={10} color="rgba(0,184,255,0.15)" />
          <div className="flex items-center gap-2 mb-4 relative z-10">
            <Activity size={16} className="text-cyber-secondary" />
            <span className="text-sm font-medium">Detection Trends</span>
            <span className="text-[10px] text-gray-500 ml-auto font-mono">{trend.length} events</span>
          </div>
          <ResponsiveContainer width="100%" height="85%">
            <AreaChart data={trend}>
              <defs>
                <linearGradient id="riskGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#00b8ff" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="#00b8ff" stopOpacity={0} />
                </linearGradient>
              </defs>
              <XAxis dataKey="i" stroke="#333" tick={{ fill: '#666', fontSize: 10 }} />
              <YAxis stroke="#333" tick={{ fill: '#666', fontSize: 10 }} />
              <Tooltip contentStyle={{ background: '#0a0e1a', border: '1px solid #1e293b', borderRadius: '8px', fontSize: 11 }} />
              <Area type="monotone" dataKey="risk" stroke="#00b8ff" fill="url(#riskGrad)" strokeWidth={2} dot={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
        {/* Risk Distribution */}
        <div className="holo-card holo-shimmer p-6">
          <div className="flex items-center gap-2 mb-4">
            <Shield size={16} className="text-cyber-danger" />
            <span className="text-sm font-medium">Risk Distribution</span>
          </div>
          <div className="space-y-4">
            {riskBreak.map(r => (
              <div key={r.label}>
                <div className="flex justify-between items-center mb-1">
                  <span className="text-xs font-medium" style={{ color: r.color }}>{r.label}</span>
                  <span className="text-xs text-gray-500 font-mono">{r.value}</span>
                </div>
                <div className="h-2 bg-cyber-border rounded-full overflow-hidden">
                  <motion.div className="h-full rounded-full" initial={{ width: 0 }} animate={{ width: `${(r.value / riskTotal) * 100}%` }} transition={{ duration: 0.6, delay: 0.1 }} style={{ background: r.color, boxShadow: `0 0 8px ${r.color}40` }} />
                </div>
              </div>
            ))}
            {riskTotal <= 1 && (
              <div className="text-center py-4">
                <div className="text-[10px] text-gray-600 italic">No risk data yet — alerts will populate this view</div>
              </div>
            )}
          </div>
        </div>
      </div>
      {/* Export Section */}
      <div className="holo-card p-4">
        <div className="flex items-center gap-2 mb-3">
          <FileText size={14} className="text-gray-400" />
          <span className="text-sm text-gray-400 font-medium">Export Reports</span>
        </div>
        <div className="flex gap-3">
          {[
            { label: 'Export CSV', icon: FileText, fn: () => exportCSV('csv'), color: 'cyber-primary' },
            { label: 'Export JSON', icon: Database, fn: () => exportCSV('json'), color: 'cyber-secondary' },
            { label: 'Export PDF', icon: FileText, fn: exportPDF, color: 'cyber-warning' },
          ].map((btn, i) => (
            <button key={i} onClick={btn.fn} className={`cyber-btn flex items-center gap-2 px-4 py-2 border border-${btn.color}/40 text-${btn.color} rounded-lg text-xs hover:bg-${btn.color}/10 transition-all`}>
              <btn.icon size={12} />{btn.label}
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

const riskToColor = (r) => r >= 0.8 ? '#ff0055' : r >= 0.5 ? '#ffbe0b' : '#00ff9d';

function ProcessTree3DPanel({ incident }) {
  const [data, setData] = useState({ nodes: [], links: [] });
  const [has3D, setHas3D] = useState(false);
  const [mod, setMod] = useState(null);
  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        await ensureToken();
        const id = incident?.id || '';
        const url = id ? `${API_BASE}/process_tree/${id}` : `${API_BASE}/process_tree/0`;
        const r = await fetchWithFallback(url, { headers: authHeaders() });
        if (r.ok) {
          const d = await r.json();
          if (!cancelled) setData(d);
        } else {
          // fallback simple demo
          if (!cancelled) setData({
            nodes: [
              { id: 1, name: 'explorer.exe', risk: 0.2, cpu: 1, writes: 4, entropy: 3.1 },
              { id: 2, name: incident?.process_name || 'malware.exe', risk: 0.92, cpu: 25, writes: 120, entropy: 7.9 }
            ],
            links: [{ source: 1, target: 2, type: 'spawn' }]
          });
        }
      } catch {
        if (!cancelled) setData({
          nodes: [{ id: 1, name: 'system', risk: 0.1 }, { id: 2, name: 'encryptor.exe', risk: 0.9 }],
          links: [{ source: 1, target: 2, type: 'spawn' }]
        });
      }
      try {
        const m = await import('react-force-graph-3d');
        if (!cancelled) { setHas3D(true); setMod(m); }
      } catch {
        if (!cancelled) setHas3D(false);
      }
    };
    load();
    return () => { cancelled = true; };
  }, [incident?.id, incident?.process_name]);
  return (
    <div className="glass-panel p-4 h-[360px] card-scan-line">
      <p className="soc-section-title">Process Tree Visualization</p>
      {has3D && mod?.default ? (
        <div className="w-full h-[300px]">
          {React.createElement(mod.default, {
            graphData: data,
            nodeLabel: n => `${n.name} (PID:${n.id}) risk:${Math.round((n.risk || 0) * 100)}%`,
            nodeAutoColorBy: n => (n.risk || 0) > 0.8 ? 'mal' : (n.risk || 0) > 0.5 ? 'sus' : 'ok',
            nodeThreeObjectExtend: true,
            linkColor: l => l.type === 'spawn' ? '#888' : l.type === 'inject' ? '#ff00ff' : '#00b8ff'
          })}
        </div>
      ) : (
        <div className="w-full h-[300px] overflow-auto">
          <div className="text-[10px] text-gray-500 mb-2">3D module not installed; showing compact 2D summary.</div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <div className="text-xs text-gray-400 mb-1">Nodes</div>
              <div className="space-y-1">
                {data.nodes.map(n => (
                  <div key={n.id} className="flex items-center gap-2 p-2 border border-cyber-border rounded">
                    <div style={{ width: 10, height: 10, background: riskToColor(n.risk || 0), borderRadius: 2 }}></div>
                    <div className="text-xs font-mono truncate">{n.name} (PID {n.id})</div>
                    <div className="text-[10px] text-gray-500 ml-auto">risk {Math.round((n.risk || 0) * 100)}%</div>
                  </div>
                ))}
              </div>
            </div>
            <div>
              <div className="text-xs text-gray-400 mb-1">Edges</div>
              <div className="space-y-1">
                {data.links.map((l, i) => (
                  <div key={i} className="text-xs font-mono p-2 border border-cyber-border rounded">
                    {l.source} → {l.target} <span className="text-gray-500">({l.type})</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function MitrePanel({ incident }) {
  const [techs, setTechs] = useState([]);
  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        await ensureToken();
        const id = incident?.id || '';
        const r = await fetchWithFallback(`${API_BASE}/mitre_mapping/${id}`, { headers: authHeaders() });
        if (r.ok) {
          const d = await r.json();
          if (!cancelled) setTechs(d.items || []);
          return;
        }
      } catch { /* fallback to defaults */ }
      if (!cancelled) setTechs([
        { id: 'T1486', name: 'Data Encrypted for Impact', level: 'confirmed' },
        { id: 'T1490', name: 'Inhibit System Recovery', level: 'confirmed' },
        { id: 'T1070', name: 'Indicator Removal', level: 'suspected' },
        { id: 'T1059', name: 'Command Execution', level: 'suspected' },
      ]);
    };
    load();
    return () => { cancelled = true; };
  }, [incident?.id]);
  const color = (lvl) => lvl === 'confirmed' ? 'bg-cyber-danger' : lvl === 'suspected' ? 'bg-cyber-warning' : 'bg-cyber-border';
  return (
    <div className="glass-panel p-4 h-full card-scan-line">
      <p className="soc-section-title">MITRE ATT&CK Mapping</p>
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        {['T1486', 'T1070', 'T1490', 'T1059', 'T1047', 'T1106', 'T1560', 'T1112'].map(t => {
          const m = techs.find(x => x.id === t);
          const lvl = m?.level || 'none';
          const isDetected = lvl === 'confirmed' || lvl === 'suspected';
          return (
            <div key={t} className={clsx('p-3 rounded-xl border text-xs transition-all', isDetected ? 'mitre-detected' : 'mitre-undetected')}>
              <div className="font-mono font-bold mb-1" style={{ color: isDetected ? '#ff1744' : '#64748b' }}>{t}</div>
              <div className="text-[10px] text-gray-400 mb-2">{m?.name || 'Not detected'}</div>
              <div className={clsx('h-1.5 rounded-full', color(lvl))} style={isDetected ? { boxShadow: '0 0 6px currentColor' } : {}}></div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function AttackSimulation({ incident }) {
  const [series, setSeries] = useState([]);
  const [i, setI] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1000);
  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        await ensureToken();
        const id = incident?.id || '';
        const r = await fetchWithFallback(`${API_BASE}/attack_replay/${id}`, { headers: authHeaders() });
        if (r.ok) {
          const d = await r.json();
          if (!cancelled) setSeries(d);
          return;
        }
      } catch { /* fallback to synthetic data */ }
      if (!cancelled) setSeries(Array.from({ length: 60 }, (_, k) => ({ timestamp: Date.now() + k * 1000, risk: Math.min(1, k / 60 + (k > 30 ? 0.3 : 0)), entropy: Math.min(1, k / 60), mods: Math.min(1, k / 45) })));
    };
    load();
    return () => { cancelled = true; };
  }, [incident?.id]);
  useEffect(() => {
    if (!playing) return;
    const t = setInterval(() => setI(v => Math.min(v + 1, Math.max(0, series.length - 1))), speed);
    return () => clearInterval(t);
  }, [playing, speed, series.length]);
  const view = series.slice(0, i + 1);
  return (
    <div className="glass-panel p-4 h-full card-scan-line">
      <div className="flex items-start justify-between">
        <p className="soc-section-title flex-1">Attack Simulation</p>
        <div className="flex items-center gap-2">
          <button onClick={() => setPlaying(p => !p)} className="px-2 py-1 border border-cyber-border rounded text-xs hover:border-cyber-primary">{playing ? 'Pause' : 'Play'}</button>
          <button onClick={() => setI(v => Math.max(0, v - 5))} className="px-2 py-1 border border-cyber-border rounded text-xs">Rewind</button>
          <button onClick={() => setI(v => Math.min(series.length - 1, v + 5))} className="px-2 py-1 border border-cyber-border rounded text-xs">Skip</button>
          <select value={speed} onChange={e => setSpeed(parseInt(e.target.value, 10))} className="bg-cyber-panel border border-cyber-border rounded px-2 py-1 text-xs">
            <option value="1000">1x</option>
            <option value="500">2x</option>
            <option value="200">5x</option>
          </select>
        </div>
      </div>
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        <div className="h-[160px] glass-panel p-2">
          <div className="text-[10px] text-gray-400 mb-1">Risk</div>
          <ResponsiveContainer width="100%" height="100%"><LineChart data={view}><XAxis dataKey="timestamp" hide /><YAxis domain={[0, 1]} /><Tooltip /><Line type="monotone" dataKey="risk" stroke="#ff0055" dot={false} /></LineChart></ResponsiveContainer>
        </div>
        <div className="h-[160px] glass-panel p-2">
          <div className="text-[10px] text-gray-400 mb-1">Entropy</div>
          <ResponsiveContainer width="100%" height="100%"><LineChart data={view}><XAxis dataKey="timestamp" hide /><YAxis domain={[0, 1]} /><Tooltip /><Line type="monotone" dataKey="entropy" stroke="#00b8ff" dot={false} /></LineChart></ResponsiveContainer>
        </div>
        <div className="h-[160px] glass-panel p-2">
          <div className="text-[10px] text-gray-400 mb-1">File Mods</div>
          <ResponsiveContainer width="100%" height="100%"><LineChart data={view}><XAxis dataKey="timestamp" hide /><YAxis domain={[0, 1]} /><Tooltip /><Line type="monotone" dataKey="mods" stroke="#ffbe0b" dot={false} /></LineChart></ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}

function FileHeatmap() {
  const [map, setMap] = useState({});
  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        await ensureToken();
        const r = await fetchWithFallback(`${API_BASE}/directory_activity`, { headers: authHeaders() });
        if (r.ok) {
          const d = await r.json();
          if (!cancelled) setMap(d || {});
          return;
        }
      } catch { /* fallback to defaults */ }
      if (!cancelled) setMap({ 'C:/Users/Documents': 124, 'C:/Users/Downloads': 45, 'C:/Users/Pictures': 12 });
    };
    load();
    const id = setInterval(load, 2000);
    return () => { cancelled = true; clearInterval(id); };
  }, []);
  const entries = Object.entries(map);
  const max = Math.max(1, ...entries.map(([, v]) => v));
  return (
    <div className="glass-panel p-4 h-full">
      <h3 className="text-gray-400 text-sm font-medium mb-2">Directory Activity Heatmap</h3>
      <div className="space-y-2">
        {entries.map(([k, v]) => {
          const pct = Math.round((v / max) * 100);
          const color = v / max > 0.66 ? 'bg-cyber-danger' : v / max > 0.33 ? 'bg-cyber-warning' : 'bg-cyber-primary';
          return (
            <div key={k}>
              <div className="text-[10px] text-gray-400 mb-1">{k}</div>
              <div className="h-2 bg-cyber-border rounded overflow-hidden">
                <div className={clsx('h-2', color)} style={{ width: `${pct}%` }} />
              </div>
            </div>
          );
        })}
        {entries.length === 0 && <div className="text-xs text-gray-500">No activity</div>}
      </div>
    </div>
  );
}

function ThreatRadar({ scores }) {
  const data = [
    { k: 'Encryption', v: scores.encryption || 0 },
    { k: 'Entropy', v: scores.entropy || 0 },
    { k: 'Anomaly', v: scores.anomaly || 0 },
    { k: 'Registry', v: scores.registry || 0 },
    { k: 'CryptoAPI', v: scores.crypto || 0 },
    { k: 'Spread', v: scores.spread || 0 },
    { k: 'ShadowCopy', v: scores.shadow || 0 },
  ];
  return (
    <div className="glass-panel p-4 h-full card-scan-line">
      <p className="soc-section-title">Threat Score Radar</p>
      <ResponsiveContainer width="100%" height={280}>
        <RadarChart data={data}>
          <PolarGrid stroke="#333" />
          <PolarAngleAxis dataKey="k" stroke="#888" />
          <PolarRadiusAxis domain={[0, 1]} stroke="#666" />
          <Radar name="risk" dataKey="v" stroke="#00b8ff" fill="#00b8ff" fillOpacity={0.3} />
        </RadarChart>
      </ResponsiveContainer>
    </div>
  );
}

// ── Simulation Lab Page ──────────────────────────────────────────
function SimulationLab() {
  const [scenarios] = useState([
    { id: 'ransomware', name: 'Ransomware Encryption', icon: Lock, color: '#ff1744', desc: 'Mass file encryption with high entropy, crypto API usage, and shadow copy deletion.', mitre: ['T1486', 'T1490'] },
    { id: 'powershell', name: 'PowerShell Attack', icon: Terminal, color: '#ffb300', desc: 'Suspicious PowerShell / script execution with encoded commands and registry persistence.', mitre: ['T1059', 'T1112'] },
    { id: 'injection', name: 'Process Injection', icon: Cpu, color: '#e040fb', desc: 'Simulates process injection via DLL hollowing and memory manipulation techniques.', mitre: ['T1055', 'T1134'] },
    { id: 'exfiltration', name: 'Data Exfiltration', icon: Network, color: '#00e5ff', desc: 'Large-scale data extraction with high file read rates and network transfer patterns.', mitre: ['T1041', 'T1567'] },
  ]);
  const [simStatus, setSimStatus] = useState({ running: false, events_generated: 0, alerts_triggered: 0 });
  const [activeScenario, setActiveScenario] = useState(null);
  const [loading, setLoading] = useState(false);
  const [simEvents, setSimEvents] = useState([]);
  const [msg, setMsg] = useState('');
  const [msgType, setMsgType] = useState('info'); // 'info' | 'error' | 'success'
  const pollRef = useRef(null);
  const wsRef = useRef(null);
  const msgTimerRef = useRef(null);

  // Clear stale message timers on unmount
  useEffect(() => {
    return () => {
      if (msgTimerRef.current) clearTimeout(msgTimerRef.current);
    };
  }, []);

  // Auto-dismiss success messages after 6 seconds
  const showMsg = (text, type = 'info') => {
    setMsg(text);
    setMsgType(type);
    if (msgTimerRef.current) clearTimeout(msgTimerRef.current);
    if (type === 'success') {
      msgTimerRef.current = setTimeout(() => setMsg(''), 6000);
    }
  };

  // Poll simulation status
  useEffect(() => {
    if (!simStatus.running) return;
    pollRef.current = setInterval(async () => {
      try {
        const r = await fetchWithFallback(`${API_BASE}/simulation/status`, { headers: authHeaders() });
        const d = await r.json();
        setSimStatus(d);
        if (!d.running) {
          clearInterval(pollRef.current);
          showMsg('Simulation completed.', 'success');
        }
      } catch { /* empty */ }
    }, 1500);
    return () => clearInterval(pollRef.current);
  }, [simStatus.running]);

  // Listen to WS for simulation alerts — with reconnection
  useEffect(() => {
    let reconnectTimer = null;
    let isMounted = true;
    const connect = () => {
      if (!isMounted) return;
      const t = getToken();
      wsRef.current = new WebSocket(`${WS_BASE}/ws/alerts?token=${t}`);
      wsRef.current.onmessage = (e) => {
        try {
          const msg = JSON.parse(e.data);
          if (msg.source === 'simulation' && msg.data) {
            setSimEvents(prev => [{ ...msg.data, ts: new Date().toLocaleTimeString() }, ...prev].slice(0, 50));
          }
        } catch { /* empty */ }
      };
      wsRef.current.onclose = () => {
        if (isMounted) reconnectTimer = setTimeout(connect, 3000);
      };
      wsRef.current.onerror = () => { /* will trigger onclose */ };
    };
    connect();
    return () => {
      isMounted = false;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      wsRef.current?.close();
    };
  }, []);

  const startSim = async (scenarioId) => {
    setLoading(true); setMsg('');
    try {
      const r = await fetchWithFallback(`${API_BASE}/simulation/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ scenario: scenarioId })
      });
      const d = await r.json();
      if (r.ok) {
        setActiveScenario(scenarioId);
        setSimStatus({ running: true, events_generated: 0, alerts_triggered: 0 });
        setSimEvents([]);
        showMsg(`${d.type || scenarioId} simulation launched!`, 'success');
      } else if (r.status === 401 || r.status === 403) {
        showMsg('Authentication required. Please log in again.', 'error');
      } else {
        showMsg(d.detail || d.message || `Failed to start simulation (HTTP ${r.status})`, 'error');
      }
    } catch (err) {
      console.error('Simulation start error:', err);
      showMsg(`Cannot reach backend server — is it running on port 8888?`, 'error');
    }
    setLoading(false);
  };

  const stopSim = async () => {
    setLoading(true);
    try {
      await fetchWithFallback(`${API_BASE}/simulation/stop`, { method: 'POST', headers: authHeaders() });
      setSimStatus(s => ({ ...s, running: false }));
      setActiveScenario(null);
      showMsg('Simulation stopped.', 'success');
    } catch {
      showMsg('Error stopping simulation', 'error');
    }
    setLoading(false);
  };

  const riskBadge = (level) => {
    const colors = { Critical: '#ff1744', High: '#ff5252', Medium: '#ffb300', Low: '#00e5ff' };
    const c = colors[level] || '#00e5ff';
    return { background: `${c}15`, color: c, border: `1px solid ${c}40` };
  };

  return (
    <div className="space-y-6">
      <HoloPageHeader icon={Zap} title="Attack Simulation Lab" subtitle="Controlled Attack Testing & Detection Validation" color="#e040fb" />

      {/* Simulation Status Banner */}
      {simStatus.running && (
        <motion.div
          initial={{ opacity: 0, y: -10 }} animate={{ opacity: 1, y: 0 }}
          className="holo-card p-4 flex items-center justify-between"
          style={{ borderLeft: '4px solid #e040fb', background: 'rgba(224, 64, 251, 0.05)' }}
        >
          <div className="flex items-center gap-4">
            <div className="relative">
              <div className="w-3 h-3 bg-green-400 rounded-full animate-pulse" />
              <div className="absolute inset-0 w-3 h-3 bg-green-400 rounded-full animate-ping opacity-30" />
            </div>
            <div>
              <div className="text-sm font-bold text-white">Simulation Active</div>
              <div className="text-[10px] text-gray-400 font-mono uppercase">
                {scenarios.find(s => s.id === activeScenario)?.name || 'Unknown'} — Generating telemetry
              </div>
            </div>
          </div>
          <div className="flex items-center gap-6">
            <div className="text-center">
              <div className="text-xl font-black font-mono text-cyber-primary">{simStatus.events_generated}</div>
              <div className="text-[10px] text-gray-500 uppercase">Events</div>
            </div>
            <div className="text-center">
              <div className="text-xl font-black font-mono text-cyber-danger">{simStatus.alerts_triggered}</div>
              <div className="text-[10px] text-gray-500 uppercase">Alerts</div>
            </div>
            <button
              onClick={stopSim} disabled={loading}
              className="px-4 py-2 bg-cyber-danger/10 border border-cyber-danger text-cyber-danger rounded-lg text-xs font-bold hover:bg-cyber-danger/20 transition-all disabled:opacity-50"
            >
              ■ STOP SIMULATION
            </button>
          </div>
        </motion.div>
      )}

      {msg && (
        <div className={`text-xs px-3 py-2 border rounded-lg flex items-center justify-between ${
          msgType === 'error' ? 'border-cyber-danger/40 bg-cyber-danger/10 text-cyber-danger' :
          msgType === 'success' ? 'border-green-500/40 bg-green-500/10 text-green-400' :
          'border-cyber-border bg-cyber-panel text-gray-300'
        }`}>
          <span>{msg}</span>
          <button onClick={() => setMsg('')} className="ml-3 opacity-60 hover:opacity-100 transition-opacity">✕</button>
        </div>
      )}

      {/* Attack Scenario Cards */}
      <div>
        <p className="soc-section-title">Attack Scenarios</p>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {scenarios.map((s) => {
            const isActive = activeScenario === s.id && simStatus.running;
            return (
              <motion.div
                key={s.id}
                initial={{ opacity: 0, y: 20 }}
                animate={{ opacity: 1, y: 0 }}
                whileHover={{ scale: 1.02, y: -2 }}
                transition={{ duration: 0.3 }}
                className="holo-card holo-shimmer p-5 relative overflow-hidden group cursor-pointer"
                style={{
                  borderColor: isActive ? s.color + '60' : undefined,
                  boxShadow: isActive ? `0 0 20px ${s.color}15` : undefined,
                }}
              >
                {/* Background glow */}
                <div className="absolute top-0 right-0 p-3 opacity-[0.06] group-hover:opacity-[0.15] transition-opacity" style={{ color: s.color }}>
                  <s.icon size={64} />
                </div>
                {/* Status indicator */}
                {isActive && (
                  <div className="absolute top-3 right-3">
                    <div className="w-2.5 h-2.5 rounded-full animate-pulse" style={{ background: s.color }} />
                  </div>
                )}
                {/* Icon + Title */}
                <div className="flex items-center gap-3 mb-3 relative z-10">
                  <div className="p-2.5 rounded-lg" style={{ background: `${s.color}12`, border: `1px solid ${s.color}30` }}>
                    <s.icon size={18} style={{ color: s.color }} />
                  </div>
                  <h4 className="text-sm font-bold text-white">{s.name}</h4>
                </div>
                {/* Description */}
                <p className="text-[11px] text-gray-400 leading-relaxed mb-3 relative z-10">{s.desc}</p>
                {/* MITRE Tags */}
                <div className="flex flex-wrap gap-1 mb-4 relative z-10">
                  {s.mitre.map(t => (
                    <span key={t} className="px-1.5 py-0.5 rounded text-[9px] font-mono font-bold"
                      style={{ background: `${s.color}15`, color: s.color, border: `1px solid ${s.color}30` }}>
                      {t}
                    </span>
                  ))}
                </div>
                {/* Launch Button */}
                <button
                  onClick={() => startSim(s.id)}
                  disabled={loading || simStatus.running}
                  className="w-full py-2 rounded-lg text-xs font-bold transition-all disabled:opacity-30 relative z-10"
                  style={{
                    background: `${s.color}12`,
                    border: `1px solid ${s.color}40`,
                    color: s.color,
                  }}
                >
                  {isActive ? '● RUNNING' : simStatus.running ? 'BUSY' : '▶ LAUNCH ATTACK'}
                </button>
                {/* Accent bar */}
                <div className="absolute bottom-0 left-0 right-0 h-[2px]" style={{ background: `linear-gradient(90deg, transparent, ${s.color}, transparent)` }} />
              </motion.div>
            );
          })}
        </div>
      </div>

      {/* Live Event Feed + Results */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Event Feed */}
        <div className="lg:col-span-2 holo-card p-5">
          <h3 className="text-gray-400 text-sm font-medium mb-4 flex items-center gap-2">
            <Activity size={16} /> Simulation Event Feed
            {simStatus.running && <span className="ml-auto text-[10px] text-green-400 animate-pulse font-mono">● LIVE</span>}
          </h3>
          <div className="overflow-auto" style={{ maxHeight: '400px' }}>
            {simEvents.length === 0 ? (
              <div className="text-center py-16 text-gray-600">
                <Zap size={32} className="mx-auto mb-3 opacity-30" />
                <p className="text-xs">Launch a simulation to see real-time detection events</p>
              </div>
            ) : (
              <div className="space-y-2">
                {simEvents.map((evt, i) => (
                  <motion.div
                    key={i}
                    initial={{ opacity: 0, x: -20 }}
                    animate={{ opacity: 1, x: 0 }}
                    className="flex items-center gap-3 p-2.5 rounded-lg bg-cyber-dark/40 border border-cyber-border/50 hover:border-cyber-border transition-colors"
                  >
                    <div className="w-1.5 h-8 rounded-full" style={riskBadge(evt.risk_level)} />
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="text-[10px] text-gray-500 font-mono">{evt.ts}</span>
                        <span className="text-xs font-bold text-white truncate">{evt.process_name}</span>
                        <span className="text-[10px] text-gray-500">PID {evt.process_id}</span>
                      </div>
                      <div className="flex items-center gap-2 mt-0.5">
                        <span className="text-[10px] font-bold px-1.5 py-0.5 rounded" style={riskBadge(evt.risk_level)}>
                          {evt.risk_level}
                        </span>
                        {evt.is_ransomware && (
                          <span className="text-[10px] font-bold px-1.5 py-0.5 rounded bg-cyber-danger/20 text-cyber-danger border border-cyber-danger/40">
                            RANSOMWARE
                          </span>
                        )}
                        <span className="text-[10px] text-gray-400">Score: {typeof evt.risk_score === 'number' ? evt.risk_score.toFixed(1) : evt.risk_score}</span>
                      </div>
                    </div>
                    <div className="text-right">
                      <div className="text-xs font-mono font-bold" style={{ color: evt.risk_score > 70 ? '#ff1744' : evt.risk_score > 40 ? '#ffb300' : '#00e5ff' }}>
                        {typeof evt.risk_score === 'number' ? Math.round(evt.risk_score) : '—'}
                      </div>
                      <div className="text-[9px] text-gray-500 uppercase">risk</div>
                    </div>
                  </motion.div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Results Panel */}
        <div className="holo-card p-5 space-y-5">
          <h3 className="text-gray-400 text-sm font-medium flex items-center gap-2">
            <BarChart3 size={16} /> Simulation Results
          </h3>
          {/* Stats */}
          <div className="space-y-3">
            {[
              { label: 'Events Generated', value: simStatus.events_generated, color: '#00e5ff' },
              { label: 'Alerts Triggered', value: simStatus.alerts_triggered, color: '#ff1744' },
              { label: 'Detection Rate', value: simStatus.events_generated > 0 ? `${Math.round((simStatus.alerts_triggered / simStatus.events_generated) * 100)}%` : '—', color: '#00ff9d' },
            ].map((stat, i) => (
              <div key={i} className="flex items-center justify-between p-3 rounded-lg bg-cyber-dark/40 border border-cyber-border/50">
                <span className="text-[11px] text-gray-400 uppercase tracking-wider">{stat.label}</span>
                <span className="text-lg font-black font-mono" style={{ color: stat.color, textShadow: `0 0 12px ${stat.color}30` }}>
                  {stat.value}
                </span>
              </div>
            ))}
          </div>

          {/* Status */}
          <div className="p-3 rounded-lg border" style={{
            borderColor: simStatus.running ? '#00ff9d40' : '#334155',
            background: simStatus.running ? 'rgba(0,255,157,0.03)' : 'rgba(15,23,42,0.5)',
          }}>
            <div className="flex items-center gap-2 mb-2">
              <div className={`w-2 h-2 rounded-full ${simStatus.running ? 'bg-green-400 animate-pulse' : 'bg-gray-600'}`} />
              <span className="text-[11px] font-bold text-gray-300 uppercase tracking-wider">
                {simStatus.running ? 'Simulation Active' : 'Idle'}
              </span>
            </div>
            <p className="text-[10px] text-gray-500 leading-relaxed">
              {simStatus.running
                ? 'Attack telemetry is being fed through the real detection pipeline. Alerts and incidents will appear in the Alerts and Incidents tabs.'
                : 'Select an attack scenario above to begin testing your detection engine.'}
            </p>
          </div>

          {/* Platform Info */}
          <div className="p-3 rounded-lg bg-cyber-dark/40 border border-cyber-border/50">
            <div className="text-[10px] text-gray-500 uppercase tracking-wider mb-2">Platform Architecture</div>
            <div className="text-[10px] text-gray-400 space-y-1 font-mono leading-relaxed">
              <div>Simulation Engine → Telemetry</div>
              <div className="text-gray-600">        ↓</div>
              <div>Detection Pipeline → ML Model</div>
              <div className="text-gray-600">        ↓</div>
              <div>Alert System → SOC Dashboard</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

function App() {
  console.log("App component rendering...");
  const [isAuthenticated, setIsAuthenticated] = useState(() => !!getToken());
  const [view, setView] = useState('dashboard');
  const [isConnected, setIsConnected] = useState(false);
  const [riskScore, setRiskScore] = useState(0);
  const [totalScanned, setTotalScanned] = useState(0);
  const [maliciousBlocks, setMaliciousBlocks] = useState(0);
  const [encryptionAttempts, setEncryptionAttempts] = useState(0);
  const [currentProcess, setCurrentProcess] = useState(null);
  const [entropyData, setEntropyData] = useState([]);
  const [timelineEvents, setTimelineEvents] = useState([]);
  const [deviceSummary, setDeviceSummary] = useState({ total: 0, at_risk: 0, isolated: 0, offline: 0 });
  const [liveRows, setLiveRows] = useState([]);
  const [detailRow, setDetailRow] = useState(null);

  const ws = useRef(null);

  useEffect(() => {
    if (!isAuthenticated) return;
    const init = async () => {
      await ensureToken();
      fetchWithFallback(`${API_BASE}/feature-importance`, { headers: authHeaders() })
         
        .then(res => res.json())
        // .then(data => setFeatureImportances(data))
        .catch(() => { });
        
      fetchWithFallback(`${API_BASE}/devices/summary`, { headers: authHeaders() })
        .then(res => res.json())
        .then(d => setDeviceSummary(d))
        .catch(() => { });
        
      fetchWithFallback(`${API_BASE}/health`, { headers: authHeaders() })
        .then(r => r.json())
         
        .then(d => d) // setDetStatus((d && d.status) || 'Unknown')
        .catch(() => { });
        
      fetchWithFallback(`${API_BASE}/incidents?status=OPEN`, { headers: authHeaders() })
        .then(r => r.json())
         
        .then(d => d) // setActiveIncidents((d && d.total) || (d && d.items ? d.items.length : 0))
        .catch(() => { });
        
      fetchWithFallback(`${API_BASE}/model_info`, { headers: authHeaders() })
        .then(r => r.json())
        .then(d => {
          try {
            // eslint-disable-next-line no-unused-vars
            const m = d && d.metrics ? (typeof d.metrics === 'string' ? JSON.parse(d.metrics) : d.metrics) : null;
            // setModelAcc(m && m.accuracy != null ? `${(m.accuracy * 100).toFixed(1)}%` : '—');
          } catch { /* empty */ }
        })
        .catch(() => { });
        
      fetchWithFallback(`${API_BASE}/drift_status`, { headers: authHeaders() })
        .then(r => r.json())
        // eslint-disable-next-line no-unused-vars
        .then(d => {
          // const items = d && d.items ? d.items : [];
          // const anyDrift = items.some(x => x.drifted);
          // setDrift(anyDrift ? 'Drift Detected' : 'Stable');
        })
        .catch(() => { });
    };
    init();
  }, [isAuthenticated]);

  useEffect(() => {
    if (!isAuthenticated) return;
    const connect = () => {
      if (ws.current && ws.current.readyState !== WebSocket.CLOSED) return;
      const t = getToken() || '';
      try {
        ws.current = new WebSocket(`${WS_BASE}/ws/monitor?token=${t}`);
        ws.current.onopen = () => { setIsConnected(true); };
        ws.current.onclose = () => {
          setIsConnected(false);
          if (getToken()) setTimeout(connect, 5000);
        };
        ws.current.onerror = () => { setIsConnected(false); };
        ws.current.onmessage = (event) => {
          const data = JSON.parse(event.data);
          const log = data.log;
          const analysis = data.analysis;
          setRiskScore(analysis.risk_score);
          setCurrentProcess(log);
          // setLogs(prev => [log, ...prev].slice(0, 50));
          setTotalScanned(prev => prev + 1);
          if (analysis.is_ransomware) setMaliciousBlocks(prev => prev + 1);
          if (log.shadow_copy_del || log.crypto_api_usage > 10) setEncryptionAttempts(prev => prev + 1);
          setLiveRows(prev => {
            const row = {
              pid: log.process_id,
              process: log.process_name,
              filesMod: log.file_mod_rate ?? null,
              entropySpike: (log.file_entropy ?? 0) > 7,
              renameRate: log.rename_rate ?? null,
              risk: analysis.risk_score,
              decision: analysis.risk_level,
              raw: { log, analysis }
            };
            return [row, ...prev].slice(0, 50);
          });
          setEntropyData(prev => [...prev, { time: log.timestamp, entropy: log.file_entropy }].slice(-20));
          if (analysis.risk_score > 30) {
            const newEvent = {
              time: log.timestamp,
              title: analysis.risk_score > 80 ? 'CRITICAL ANOMALY' : 'SUSPICIOUS BEHAVIOR',
              desc: `PID ${log.process_id} (${log.process_name}) showed ${log.file_entropy > 7 ? 'high entropy spike' : 'abnormal API usage'}`,
              type: analysis.risk_score > 80 ? 'danger' : 'info'
            };
            setTimelineEvents(prev => [newEvent, ...prev].slice(0, 10));
          }
        };
      } catch {
        setIsConnected(false);
      }
    };
    connect();
    return () => ws.current?.close();
  }, [isAuthenticated]);

  const promoteIfNeeded = async () => {
    try {
      await ensureToken();
      await fetchWithFallback(`${API_BASE}/admin/promote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ username: 'admin', role: 'ADMIN' })
      });
    } catch { /* ignore promotion error */ }
  };
  const killRow = async (r) => {
    await promoteIfNeeded();
    const qs = new URLSearchParams({ pid: String(r.pid) });
    await fetchWithFallback(`${API_BASE}/response/kill?${qs.toString()}`, { method: 'POST', headers: authHeaders() });
  };
  const snapshotRow = async (r) => {
    await promoteIfNeeded();
    const body = { pid: r.pid, process_name: r.process, payload: r.raw };
    await fetchWithFallback(`${API_BASE}/response/snapshot`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...authHeaders() }, body: JSON.stringify(body) });
  };
  const exportRow = (r) => {
    const blob = new Blob([JSON.stringify(r.raw, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = `log_${r.pid}.json`; a.click(); URL.revokeObjectURL(url);
  };



  const handleLogout = () => { clearToken(); setIsAuthenticated(false); ws.current?.close(); };

  // Show login page if not authenticated
  if (!isAuthenticated) {
    return <LoginPage onLogin={() => setIsAuthenticated(true)} />;
  }

  return (
    <div className="min-h-screen text-white p-6 font-sans">
      {/* Header — SOC Command Bar */}
      <header className="flex justify-between items-center mb-6 px-5 py-3" style={{ background: '#111827', borderRadius: '16px', border: '1px solid #1e293b', boxShadow: '0 4px 24px rgba(0,0,0,0.6)' }}>
        <div className="flex items-center gap-3">
          <div>
            <h1 className="text-lg font-semibold tracking-wider">RANSOMWARE<span style={{ color: '#00e5ff' }}>GUARD</span> AI</h1>
            <p className="text-[10px] text-gray-500 font-mono uppercase flex items-center gap-2">
              System Status: {isConnected ? <span style={{ color: '#00e5ff' }} className="animate-pulse">Online</span> : <span style={{ color: '#ff1744' }}>Offline</span>}
              {!isConnected && <button onClick={() => window.location.reload()} className="px-1.5 py-0.5 bg-cyber-primary/10 border border-cyber-primary text-cyber-primary rounded hover:bg-cyber-primary/20 transition-all cursor-pointer">Reconnect</button>}
              <span className="opacity-40">| Build v1.0.4-Stable</span>
            </p>
          </div>
        </div>
        <div className="flex gap-1 flex-wrap items-center">
          {['dashboard', 'alerts', 'incidents', 'graph', 'explainer', 'timeline', 'trust', 'model', 'dataset', 'drift', 'analytics', 'simulation', 'settings'].map(v => (
            <button key={v} onClick={() => setView(v)} className="px-3 py-1.5 text-sm font-medium transition-all duration-150 relative"
              style={{
                color: view === v ? '#00e5ff' : '#94a3b8',
                background: view === v ? 'rgba(0, 229, 255, 0.06)' : 'transparent',
                borderRadius: '8px',
              }}>
              {v.charAt(0).toUpperCase() + v.slice(1)}
              {view === v && <span className="absolute bottom-0 left-2 right-2 h-[2px] rounded-full" style={{ background: '#00e5ff', boxShadow: '0 0 6px rgba(0, 229, 255, 0.4)' }} />}
            </button>
          ))}
          <button onClick={handleLogout} className="px-3 py-1.5 text-sm font-medium rounded-lg transition-all" style={{ color: '#ff1744', background: 'rgba(255, 23, 68, 0.06)' }}>
            Logout
          </button>
          <div className="hidden md:flex flex-col items-end justify-center ml-3">
            <span className="text-[10px] text-gray-500 font-mono">NEURAL ENGINE LOAD</span>
            <div className="w-28 h-1 rounded-full mt-1 overflow-hidden" style={{ background: '#1e293b' }}>
              <div
                className="h-full rounded-full w-[40%]"
                style={{ background: 'linear-gradient(90deg, #00e5ff, #0088cc)' }}
              />
            </div>
          </div>
        </div>
      </header>

      {view === 'dashboard' ? (
        <>
          {/* ── THREAT LEVEL ORB — Hero Section ── */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-6 mb-6">
            <div className="md:col-span-1">
              <ThreatLevelOrb score={riskScore} />
            </div>
            <div className="md:col-span-3 grid grid-cols-1 md:grid-cols-4 gap-6">
              <StatCard title="Total Files Scanned" value={totalScanned} icon={Shield} color="cyber-primary" />
              <StatCard title="Malicious Blocks" value={maliciousBlocks} icon={AlertTriangle} color="cyber-danger" />
              <StatCard title="Encryption Attempts" value={encryptionAttempts} icon={Lock} color="cyber-danger" />
              <StatCard title="Anomaly Score" value={Math.round(riskScore)} icon={Zap} color="cyber-warning" />
            </div>
          </div>

          {/* ── COMMAND ROW — Equal Height Panels ── */}
          <div className="mb-6">
            <p className="soc-section-title">Command Overview</p>
            <div className="command-row">
              <div className="glass-panel card-scan-line">
                <RiskGauge score={riskScore} />
              </div>
              <div className="glass-panel card-scan-line">
                <EntropyGraph data={entropyData} />
              </div>
              <div className="glass-panel card-scan-line">
                <AttackTimeline events={timelineEvents} />
              </div>
            </div>
          </div>

          {/* ── DEVICE STATUS — Stat Cards Row 2 ── */}
          <div className="mb-6">
            <p className="soc-section-title">Device Fleet Status</p>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
              <StatCard title="Total Devices" value={deviceSummary.total || 0} icon={Server} color="cyber-primary" />
              <StatCard title="Devices At Risk" value={deviceSummary.at_risk || 0} icon={AlertTriangle} color="cyber-danger" />
              <StatCard title="Isolated Devices" value={deviceSummary.isolated || 0} icon={Lock} color="cyber-warning" />
              <StatCard title="Offline Devices" value={deviceSummary.offline || 0} icon={Database} color="cyber-primary" />
            </div>
          </div>

          {/* ── MONITOR + LIVE FEED ── */}
          <div className="mb-6">
            <p className="soc-section-title">Monitor Controls</p>
            <MonitorControls />
          </div>
          <div>
            <p className="soc-section-title">Real-Time Process Feed</p>
            <RealTimePanel
              rows={liveRows}
              onView={(r) => setDetailRow(r)}
              onKill={killRow}
              onSnapshot={snapshotRow}
              onExport={exportRow}
            />
          </div>
          <AnimatePresence>
            {detailRow && (
              <motion.div
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                className="fixed inset-0 bg-black/60 z-50 flex items-center justify-center"
              >
                <div className="w-full max-w-2xl bg-cyber-dark border border-cyber-border rounded-lg p-6">
                  <div className="flex items-center justify-between mb-4">
                    <div className="text-lg font-bold">Details: PID {detailRow.pid}</div>
                    <button onClick={() => setDetailRow(null)} className="px-3 py-1 border border-cyber-border rounded hover:border-cyber-primary">Close</button>
                  </div>
                  <pre className="text-xs overflow-auto max-h-[60vh]">{JSON.stringify(detailRow.raw, null, 2)}</pre>
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </>
      ) : view === 'incidents' ? (
        <IncidentsPage
          onKill={(pid) => { if (pid) { const qs = new URLSearchParams({ pid: String(pid) }); promoteIfNeeded().then(() => fetchWithFallback(`${API_BASE}/response/kill?${qs.toString()}`, { method: 'POST', headers: authHeaders() })); } }}
          onQuarantine={(pid) => { if (pid) { const qs = new URLSearchParams({ pid: String(pid) }); promoteIfNeeded().then(() => fetchWithFallback(`${API_BASE}/response/suspend?${qs.toString()}`, { method: 'POST', headers: authHeaders() })); } }}
          onExport={() => { }}
          onRetrain={(inc) => { promoteIfNeeded().then(() => fetchWithFallback(`${API_BASE}/response/snapshot`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...authHeaders() }, body: JSON.stringify({ pid: inc?.pid || 0, process_name: inc?.process_name || '', payload: { type: 'retrain_request', incident_id: inc?.id } }) })); }}
        />
      ) : view === 'model' ? (
        <ModelPage />
      ) : view === 'dataset' ? (
        <DatasetPage />
      ) : view === 'drift' ? (
        <DriftPage />
      ) : view === 'analytics' ? (
        <AnalyticsPage />
      ) : view === 'simulation' ? (
        <SimulationLab />
      ) : view === 'graph' ? (
        <AttackGraphExplorer />
      ) : view === 'explainer' ? (
        <DetectionExplainer />
      ) : view === 'timeline' ? (
        <IncidentTimeline />
      ) : view === 'trust' ? (
        <TrustPanel />
      ) : view === 'settings' ? (
        <SettingsPage />
      ) : (
        <AlertsPage />
      )}

      {/* Alert Banner */}
      <AnimatePresence>
        {riskScore > 85 && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: 'auto', opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            className="fixed bottom-0 left-0 right-0 bg-cyber-danger/90 backdrop-blur-md p-6 z-50 border-t-4 border-red-500 shadow-[0_-20px_50px_rgba(255,0,85,0.3)]"
          >
            <div className="container mx-auto flex items-center justify-between">
              <div className="flex items-center gap-6 text-white">
                <div className="p-3 bg-white rounded-full animate-bounce">
                  <AlertTriangle size={32} className="text-cyber-danger" />
                </div>
                <div>
                  <h2 className="text-2xl font-black italic tracking-tighter">RANSOMWARE ATTACK DETECTED</h2>
                  <p className="font-mono text-sm opacity-90">PROCESS: {currentProcess?.process_name} (PID: {currentProcess?.process_id}) | ACTION: ISOLATION RECOMMENDED</p>
                </div>
              </div>
              <div className="flex gap-4">
                <button className="px-8 py-3 bg-transparent border-2 border-white text-white font-bold rounded hover:bg-white/10 transition-all">
                  DISMISS
                </button>
                <button className="px-8 py-3 bg-white text-cyber-danger font-black rounded hover:bg-gray-100 transition-all shadow-xl hover:scale-105 active:scale-95">
                  KILL PROCESS & ISOLATE
                </button>
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

    </div>
  );
}

export default App;
