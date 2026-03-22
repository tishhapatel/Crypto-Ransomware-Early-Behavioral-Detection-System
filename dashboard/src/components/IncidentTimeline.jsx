import React, { useState, useEffect, useCallback } from 'react';
import { AnimatePresence } from 'framer-motion';
// eslint-disable-next-line no-unused-vars
import { motion } from 'framer-motion';
import { Clock, AlertTriangle, Shield, ChevronDown, ChevronUp, Filter } from 'lucide-react';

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

const SEVERITY_CONFIG = {
  Critical: { color: '#ff1744', bg: 'rgba(255,23,68,0.08)', border: 'rgba(255,23,68,0.25)', icon: '🔴' },
  High:     { color: '#ff9100', bg: 'rgba(255,145,0,0.08)', border: 'rgba(255,145,0,0.25)', icon: '🟠' },
  Medium:   { color: '#ffea00', bg: 'rgba(255,234,0,0.08)', border: 'rgba(255,234,0,0.25)', icon: '🟡' },
  Low:      { color: '#00e5ff', bg: 'rgba(0,229,255,0.08)', border: 'rgba(0,229,255,0.25)', icon: '🟢' },
};

function TimelineNode({ incident, isExpanded, onToggle, onAction }) {
  const cfg = SEVERITY_CONFIG[incident.severity] || SEVERITY_CONFIG.Low;
  const ts = incident.created_at || incident.timestamp;
  const formattedTime = ts ? new Date(ts).toLocaleString() : 'Unknown time';

  return (
    <motion.div
      initial={{ opacity: 0, x: -15 }}
      animate={{ opacity: 1, x: 0 }}
      className="relative pl-8"
    >
      {/* Timeline dot */}
      <div
        className="absolute left-0 top-3 w-4 h-4 rounded-full border-2"
        style={{
          background: cfg.bg,
          borderColor: cfg.color,
          boxShadow: `0 0 8px ${cfg.color}30`,
        }}
      >
        <div className="absolute inset-[3px] rounded-full" style={{ background: cfg.color }} />
      </div>

      <div
        className="p-3 rounded-lg mb-3 cursor-pointer hover:brightness-110 transition-all"
        style={{ background: cfg.bg, border: `1px solid ${cfg.border}` }}
        onClick={onToggle}
      >
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase"
              style={{ color: cfg.color, background: `${cfg.color}15`, border: `1px solid ${cfg.color}30` }}>
              {incident.severity}
            </span>
            <span className="text-xs font-medium text-gray-300">
              {incident.process_name || incident.title || 'Unknown Process'}
            </span>
            {incident.process_id && (
              <span className="text-[10px] text-gray-500 font-mono">PID: {incident.process_id}</span>
            )}
          </div>
          <div className="flex items-center gap-2">
            <span className="text-[10px] text-gray-500 font-mono">{formattedTime}</span>
            {isExpanded ? <ChevronUp size={12} className="text-gray-500" /> : <ChevronDown size={12} className="text-gray-500" />}
          </div>
        </div>

        {incident.description && (
          <p className="text-[11px] text-gray-400 mt-1.5 leading-relaxed line-clamp-2">{incident.description}</p>
        )}

        {/* MITRE technique */}
        {incident.mitre_technique && (
          <span className="inline-block mt-1.5 px-1.5 py-0.5 rounded text-[9px] font-mono font-bold"
            style={{ background: 'rgba(255,23,68,0.1)', color: '#ff1744', border: '1px solid rgba(255,23,68,0.2)' }}>
            {incident.mitre_technique}
          </span>
        )}

        <AnimatePresence>
          {isExpanded && (
            <motion.div
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: 'auto' }}
              exit={{ opacity: 0, height: 0 }}
              className="mt-3 pt-3 border-t space-y-2"
              style={{ borderColor: cfg.border }}
            >
              {/* Details */}
              <div className="grid grid-cols-2 gap-2 text-[10px]">
                {incident.risk_score != null && (
                  <div>
                    <span className="text-gray-500">Risk Score: </span>
                    <span className="font-mono font-bold" style={{ color: cfg.color }}>{Math.round(incident.risk_score)}</span>
                  </div>
                )}
                {incident.hostname && (
                  <div>
                    <span className="text-gray-500">Host: </span>
                    <span className="text-gray-300 font-mono">{incident.hostname}</span>
                  </div>
                )}
                {incident.status && (
                  <div>
                    <span className="text-gray-500">Status: </span>
                    <span className="text-gray-300 font-mono uppercase">{incident.status}</span>
                  </div>
                )}
                {incident.id && (
                  <div>
                    <span className="text-gray-500">ID: </span>
                    <span className="text-gray-300 font-mono">{incident.id}</span>
                  </div>
                )}
              </div>

              {/* Response details if available */}
              {incident.response_details && (
                <div className="p-2 rounded bg-cyber-dark/50 border border-cyber-border/30">
                  <div className="text-[10px] text-gray-500 uppercase mb-1">Response Details</div>
                  <pre className="text-[10px] text-gray-400 font-mono whitespace-pre-wrap">
                    {typeof incident.response_details === 'string' ? incident.response_details : JSON.stringify(incident.response_details, null, 2)}
                  </pre>
                </div>
              )}

              {/* Action buttons */}
              <div className="flex gap-2 pt-1">
                <button
                  onClick={(e) => { e.stopPropagation(); onAction('kill', incident); }}
                  className="px-2.5 py-1 text-[10px] font-bold border border-cyber-danger text-cyber-danger rounded hover:bg-cyber-danger/10 transition-all"
                >
                  Kill Process
                </button>
                <button
                  onClick={(e) => { e.stopPropagation(); onAction('quarantine', incident); }}
                  className="px-2.5 py-1 text-[10px] font-bold border border-cyber-warning text-cyber-warning rounded hover:bg-cyber-warning/10 transition-all"
                >
                  Quarantine
                </button>
                <button
                  onClick={(e) => { e.stopPropagation(); onAction('resolve', incident); }}
                  className="px-2.5 py-1 text-[10px] font-bold border border-cyber-primary text-cyber-primary rounded hover:bg-cyber-primary/10 transition-all"
                >
                  Resolve
                </button>
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </motion.div>
  );
}

export default function IncidentTimeline() {
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(false);
  const [expandedId, setExpandedId] = useState(null);
  const [filterSeverity, setFilterSeverity] = useState('');
  const [filterStatus, setFilterStatus] = useState('');

  const fetchIncidents = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (filterStatus) params.set('status', filterStatus);
      const res = await fetch(`${API_BASE}/incidents?${params}`, { headers: authHeaders() });
      if (res.ok) {
        const data = await res.json();
        let items = data.items || [];
        // Sort by time descending
        items.sort((a, b) => {
          const ta = new Date(a.created_at || a.timestamp || 0).getTime();
          const tb = new Date(b.created_at || b.timestamp || 0).getTime();
          return tb - ta;
        });
        setIncidents(items);
      }
    } catch (err) {
      console.error('Failed to fetch incidents', err);
    }
    setLoading(false);
  }, [filterStatus]);

  useEffect(() => {
    fetchIncidents();
    const id = setInterval(fetchIncidents, 15000);
    return () => clearInterval(id);
  }, [fetchIncidents]);

  const filtered = filterSeverity
    ? incidents.filter(i => i.severity === filterSeverity)
    : incidents;

  const handleAction = async (action, incident) => {
    try {
      if (action === 'kill' && incident.process_id) {
        await fetch(`${API_BASE}/response/kill?pid=${incident.process_id}`, { method: 'POST', headers: authHeaders() });
      } else if (action === 'quarantine' && incident.process_id) {
        await fetch(`${API_BASE}/response/suspend?pid=${incident.process_id}`, { method: 'POST', headers: authHeaders() });
      } else if (action === 'resolve' && incident.id) {
        await fetch(`${API_BASE}/incidents/${incident.id}/resolve`, { method: 'POST', headers: authHeaders() });
      }
      fetchIncidents();
    } catch (err) {
      console.error('Action failed', err);
    }
  };

  // Severity summary
  const counts = {};
  incidents.forEach(i => { counts[i.severity] = (counts[i.severity] || 0) + 1; });

  return (
    <div className="space-y-4">
      {/* Header */}
      <motion.div initial={{ opacity: 0, y: -8 }} animate={{ opacity: 1, y: 0 }} className="flex items-center gap-3">
        <div className="w-10 h-10 rounded-xl flex items-center justify-center" style={{ background: 'rgba(213, 0, 249, 0.06)', border: '1px solid rgba(213, 0, 249, 0.15)' }}>
          <Clock size={20} style={{ color: '#d500f9' }} />
        </div>
        <div>
          <h2 className="text-lg font-semibold tracking-wider uppercase text-white">Incident Timeline</h2>
          <div className="flex items-center gap-2">
            <div className="w-6 h-px" style={{ background: 'linear-gradient(90deg, rgba(213,0,249,0.6), transparent)' }} />
            <p className="text-[10px] text-gray-500 font-mono uppercase tracking-wider">Chronological Attack Flow</p>
          </div>
        </div>
      </motion.div>

      {/* Summary Cards */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <div className="p-3 rounded-lg" style={{ background: '#111827', border: '1px solid #1e293b' }}>
          <div className="text-[10px] text-gray-500 uppercase">Total</div>
          <div className="text-xl font-black font-mono text-white">{incidents.length}</div>
        </div>
        {Object.entries(SEVERITY_CONFIG).map(([sev, cfg]) => (
          <div key={sev} className="p-3 rounded-lg cursor-pointer hover:brightness-110 transition-all"
            style={{ background: filterSeverity === sev ? cfg.bg : '#111827', border: `1px solid ${filterSeverity === sev ? cfg.border : '#1e293b'}` }}
            onClick={() => setFilterSeverity(filterSeverity === sev ? '' : sev)}>
            <div className="text-[10px] text-gray-500 uppercase">{sev}</div>
            <div className="text-xl font-black font-mono" style={{ color: cfg.color }}>{counts[sev] || 0}</div>
          </div>
        ))}
      </div>

      {/* Filters */}
      <div className="flex gap-3 items-center p-3 rounded-lg" style={{ background: '#111827', border: '1px solid #1e293b' }}>
        <Filter size={12} className="text-gray-500" />
        <select
          value={filterStatus}
          onChange={e => setFilterStatus(e.target.value)}
          className="bg-cyber-dark border border-cyber-border rounded px-3 py-1.5 text-xs outline-none focus:border-cyber-primary"
        >
          <option value="">All Status</option>
          <option value="OPEN">Open</option>
          <option value="IN_PROGRESS">In Progress</option>
          <option value="RESOLVED">Resolved</option>
        </select>
        <button onClick={fetchIncidents} className="px-3 py-1.5 text-xs border border-cyber-primary text-cyber-primary rounded hover:bg-cyber-primary/10">
          Refresh
        </button>
        <span className="text-[10px] text-gray-500 ml-auto font-mono">
          Showing {filtered.length} of {incidents.length} incidents
        </span>
      </div>

      {/* Timeline */}
      <div className="relative">
        {/* Vertical line */}
        <div className="absolute left-[7px] top-0 bottom-0 w-px" style={{ background: 'linear-gradient(180deg, #1e293b, rgba(30,41,59,0.2))' }} />

        {loading && filtered.length === 0 && (
          <div className="p-12 text-center">
            <Clock size={24} className="animate-spin text-gray-600 mx-auto mb-2" />
            <p className="text-xs text-gray-500">Loading incidents…</p>
          </div>
        )}

        {!loading && filtered.length === 0 && (
          <div className="p-12 text-center ml-8 rounded-lg" style={{ background: '#111827', border: '1px solid #1e293b' }}>
            <Shield size={32} className="text-gray-600 mx-auto mb-3" />
            <p className="text-sm text-gray-500">No incidents found</p>
            <p className="text-xs text-gray-600 mt-1">Incidents appear when the detection engine flags threats</p>
          </div>
        )}

        {filtered.map(inc => (
          <TimelineNode
            key={inc.id}
            incident={inc}
            isExpanded={expandedId === inc.id}
            onToggle={() => setExpandedId(expandedId === inc.id ? null : inc.id)}
            onAction={handleAction}
          />
        ))}
      </div>
    </div>
  );
}
