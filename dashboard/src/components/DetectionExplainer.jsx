import React, { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Search, Zap, Shield, AlertTriangle, ShieldAlert, Cpu, Activity, Server, Network, ShieldCheck, ChevronDown, ChevronUp, Terminal, Play, Square, Crosshair, ArrowRight, XCircle, AlertOctagon } from 'lucide-react';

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

const LAYER_CONFIG = {
  deterministic: { label: 'YARA/IOC Signatures', color: '#ff1744', icon: <Terminal size={14}/> },
  behavioral:    { label: 'Process Behavior', color: '#ff9100', icon: <Activity size={14}/> },
  statistical:   { label: 'Statistical Anomaly', color: '#ffea00', icon: <Network size={14}/> },
  ml_ensemble:   { label: 'AI Ensemble Engine', color: '#00e5ff', icon: <Cpu size={14}/> },
  temporal:      { label: 'Kill-Chain Tracking', color: '#d500f9', icon: <Server size={14}/> },
};

const PRESETS = {
  ransomware: {
    name: 'Advanced Ransomware',
    desc: 'High entropy & shadow copy deletion',
    payload: {
      process_name: 'evil_encryptor.exe', process_id: 6666, hostname: 'VICTIM-PC',
      file_entropy: 7.95, file_mod_rate: 120, extension_changes: 25,
      shadow_copy_del: 1, crypto_api_usage: 42, registry_persistence: 1,
      anomaly_score: 92, rename_rate: 15, file_path: 'C:\\Users\\docs\\report.xlsx.locked',
      high_entropy_write_ratio: 0.85, rapid_extension_switch_flag: true,
    }
  },
  benign: {
    name: 'Standard Developer',
    desc: 'Normal compile and write patterns',
    payload: {
      process_name: 'msbuild.exe', process_id: 1234, hostname: 'DEV-WORKSTATION',
      file_entropy: 3.2, file_mod_rate: 5, extension_changes: 0,
      shadow_copy_del: 0, crypto_api_usage: 0, registry_persistence: 0,
      anomaly_score: 5, rename_rate: 0, file_path: 'C:\\src\\build\\output.dll',
      high_entropy_write_ratio: 0.15,
    }
  },
  suspicious: {
    name: 'Evasive PowerShell',
    desc: 'Encoded commands & persistence',
    payload: {
      process_name: 'powershell.exe', process_id: 4321, hostname: 'ADMIN-PC',
      file_entropy: 6.8, file_mod_rate: 2, extension_changes: 0,
      shadow_copy_del: 0, crypto_api_usage: 8, registry_persistence: 1,
      anomaly_score: 65, rename_rate: 0, file_path: 'C:\\temp\\payload.ps1',
      high_entropy_write_ratio: 0.35,
    }
  },
};

export default function DetectionExplainer() {
  const [inputJson, setInputJson] = useState(JSON.stringify(PRESETS.ransomware.payload, null, 2));
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [liveMode, setLiveMode] = useState(false);
  const [expandedLayers, setExpandedLayers] = useState(new Set(Object.keys(LAYER_CONFIG)));

  const analyze = async () => {
    setLoading(true);
    setError('');
    
    try {
      let payload;
      try { payload = JSON.parse(inputJson); } catch { setError('Invalid JSON Payload'); setLoading(false); return; }

      const res = await fetch(`${API_BASE}/layered-detect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify(payload),
      });

      if (!res.ok) throw new Error(`API error: ${res.status}`);
      const data = await res.json();
      setResult(data);
    } catch (err) {
      setError(err.message || 'Failed to reach backend analysis engine. Check connection.');
    }
    setLoading(false);
  };

  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => {
    let interval;
    if (liveMode) {
      interval = setInterval(() => {
        analyze();
      }, 5000);
    }
    return () => clearInterval(interval);
  }, [liveMode, inputJson]);

  const toggleLayer = (name) => {
    setExpandedLayers(prev => {
      const next = new Set(prev);
      if (next.has(name)) next.delete(name); else next.add(name);
      return next;
    });
  };

  // ── Extract Feature Insights ──
  const extractInsights = (data) => {
    if (!data) return [];
    let p;
    try { p = JSON.parse(inputJson); } catch { return []; }
    const insights = [];
    if (p.file_entropy > 7.0) insights.push({ msg: `High Entropy (${p.file_entropy})`, icon: <AlertTriangle size={12}/>, color: '#ff1744' });
    if (p.shadow_copy_del > 0) insights.push({ msg: `Shadow Copies Deleted`, icon: <XCircle size={12}/>, color: '#ff1744' });
    if (p.file_mod_rate > 50) insights.push({ msg: `Mass File Writes (${p.file_mod_rate}/s)`, icon: <Zap size={12}/>, color: '#ff9100' });
    if (p.crypto_api_usage > 10) insights.push({ msg: `Cryptographic APIs Hooked`, icon: <ShieldAlert size={12}/>, color: '#ff9100' });
    if (p.registry_persistence > 0) insights.push({ msg: `Registry Run Key Modified`, icon: <Terminal size={12}/>, color: '#ffea00' });
    
    if (insights.length === 0) {
      insights.push({ msg: `No overt malicious features extracted`, icon: <ShieldCheck size={12}/>, color: '#00e5ff' });
    }
    return insights;
  };

  const severityColor = (sev) => {
    if (sev === 'Critical' || sev === 'Malicious' || sev === 'ransomware') return '#ff1744';
    if (sev === 'High' || sev === 'Suspicious' || sev === 'suspicious') return '#ff9100';
    if (sev === 'Medium') return '#ffea00';
    return '#00e5ff'; // Safe/Low
  };
  
  const vColor = result ? severityColor(result.severity) : '#00e5ff';
  const score = result?.final_score || 0;
  const insights = extractInsights(result);
  
  let processName = "Unknown";
  try { processName = JSON.parse(inputJson).process_name || "Unknown"; } catch (e) { /* ignore */ }

  return (
    <div className="flex flex-col lg:flex-row gap-6 h-full">
      
      {/* LEFT PANE: TELEMETRY INGESTION */}
      <div className="w-full lg:w-1/3 flex flex-col gap-4">
        <div className="flex items-center justify-between border-b pb-2" style={{ borderColor: '#1e293b' }}>
          <div className="flex items-center gap-2">
            <Terminal size={18} className="text-cyber-primary" />
            <h2 className="text-sm font-bold tracking-wider uppercase text-white">Event Telemetry</h2>
          </div>
          <button 
            onClick={() => setLiveMode(!liveMode)}
            className={`flex items-center gap-1.5 px-2 py-1 rounded text-[10px] font-bold uppercase transition-all ${liveMode ? 'bg-red-500/20 text-red-500 border border-red-500/50' : 'bg-transparent text-gray-500 border border-gray-700 hover:text-white'}`}
          >
            {liveMode ? <><Square size={10} fill="currentColor"/> Live Active</> : <><Play size={10} fill="currentColor"/> Live Mode</>}
          </button>
        </div>

        <div className="grid grid-cols-2 gap-2">
          {Object.entries(PRESETS).map(([key, preset]) => (
            <button
              key={key}
              onClick={() => setInputJson(JSON.stringify(preset.payload, null, 2))}
              className="p-2 rounded border text-left transition-all col-span-1 border-gray-800 bg-gray-900/50 hover:border-cyber-primary/50"
            >
              <div className="text-xs font-bold text-gray-300">{preset.name}</div>
              <div className="text-[9px] text-gray-500 mt-0.5 truncate">{preset.desc}</div>
            </button>
          ))}
        </div>

        <div className="flex-1 min-h-[400px] flex flex-col rounded-md border border-gray-800 bg-[#0B1015] relative">
          <textarea
            value={inputJson}
            onChange={e => setInputJson(e.target.value)}
            className="flex-1 w-full bg-transparent text-[#00ffcc] text-[11px] font-mono p-4 outline-none resize-none leading-relaxed"
            spellCheck={false}
          />
        </div>

        <button
          onClick={analyze}
          disabled={loading || liveMode}
          className="w-full py-3 bg-cyber-primary/10 border border-cyber-primary text-cyber-primary font-bold rounded hover:bg-cyber-primary/20 transition-all disabled:opacity-50 flex items-center justify-center gap-2 uppercase tracking-wide text-xs"
        >
          {loading ? <><Zap size={14} className="animate-spin" /> Fusing Layers...</> : <><Crosshair size={14} /> Correlate & Analyze</>}
        </button>
        
        {error && (
          <div className="p-3 rounded text-[10px] font-mono text-cyber-danger border border-cyber-danger/30 bg-cyber-danger/10 flex items-start gap-2">
            <AlertOctagon size={14} className="shrink-0" />
            <div>{error}</div>
          </div>
        )}
      </div>

      {/* RIGHT PANE: SOC DECISION INTERFACE */}
      <div className="w-full lg:w-2/3 flex flex-col gap-4">
        {!result && !loading && (
          <div className="h-full flex flex-col items-center justify-center border border-dashed border-gray-800 rounded-lg bg-gray-900/20 text-gray-500">
            <ShieldAlert size={48} className="mb-4 opacity-20" />
            <p className="text-sm font-medium uppercase tracking-widest">Awaiting Telemetry</p>
            <p className="text-xs opacity-60 mt-2">Inject payload via Left Pane to generate SOC Actionable Intelligence.</p>
          </div>
        )}

        {result && (
          <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="space-y-4">
            
            {/* 1. RESULT SUMMARY HEADER */}
            <div className="grid grid-cols-3 gap-4">
              <div className="col-span-2 p-5 rounded-lg border bg-gray-900/40 relative overflow-hidden" style={{ borderColor: `${vColor}40` }}>
                <div className="absolute top-0 right-0 w-32 h-32 blur-3xl rounded-full opacity-20" style={{ background: vColor }} />
                <div className="text-[10px] font-mono text-gray-500 uppercase tracking-widest mb-1">Autonomous Verdict</div>
                <div className="flex items-end gap-3">
                  <div className="text-4xl font-black font-mono tracking-tighter shadow-sm" style={{ color: vColor }}>
                    {score.toFixed(1)}
                  </div>
                  <div className="pb-1.5 flex items-center gap-2">
                    <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider" style={{ background: `${vColor}20`, color: vColor, border: `1px solid ${vColor}50` }}>
                      {result.severity || 'UNKNOWN'}
                    </span>
                    <span className="text-xs font-mono text-gray-400">
                      Conf: {((result.confidence || 0.95)*100).toFixed(0)}%
                    </span>
                  </div>
                </div>
                {result.explanation && (
                  <div className="mt-4 text-xs text-gray-400 leading-relaxed border-l-2 pl-3" style={{ borderColor: vColor }}>
                    <span className="text-gray-200 font-semibold">{processName}</span> {result.explanation.replace('The behavior', '')}
                  </div>
                )}
              </div>
              
              {/* RECOMMENDED RESPONSE PANE */}
              <div className="col-span-1 p-4 rounded-lg border border-gray-800 bg-gray-900/40 flex flex-col justify-between">
                <div>
                  <div className="text-[10px] font-mono text-gray-500 uppercase tracking-widest mb-2 flex items-center gap-1"><AlertTriangle size={10}/> Response Protocol</div>
                  {score > 80 ? (
                    <div className="text-xs text-cyber-danger font-bold mb-2">Automated Containment Required</div>
                  ) : score > 40 ? (
                    <div className="text-xs text-cyber-warning font-bold mb-2">Analyst Review Recommended</div>
                  ) : (
                    <div className="text-xs text-cyber-primary font-bold mb-2">Observation Mode Only</div>
                  )}
                </div>
                <div className="flex flex-col gap-2">
                  <button className={`w-full py-1.5 rounded text-[10px] font-bold uppercase transition-all ${score > 80 ? 'bg-red-500/20 text-red-500 border border-red-500/50 hover:bg-red-500/30' : 'bg-gray-800 text-gray-500 cursor-not-allowed'}`}>
                    Isolate Host
                  </button>
                  <button className={`w-full py-1.5 rounded text-[10px] font-bold uppercase transition-all ${score > 40 ? 'bg-orange-500/20 text-orange-500 border border-orange-500/50 hover:bg-orange-500/30' : 'bg-gray-800 text-gray-500 cursor-not-allowed'}`}>
                    Kill Process Tree
                  </button>
                </div>
              </div>
            </div>

            {/* 3. ATTACK FLOW MINI GRAPH & INSIGHTS */}
            <div className="grid grid-cols-2 gap-4">
              <div className="p-4 rounded-lg border border-gray-800 bg-gray-900/30">
                <div className="text-[10px] font-mono text-gray-500 uppercase tracking-widest mb-4">Extracted Features</div>
                <div className="flex flex-col gap-2">
                  {insights.map((ins, i) => (
                    <div key={i} className="flex items-center gap-2 text-[11px] px-2 py-1.5 rounded border bg-black/40" style={{ borderColor: `${ins.color}30`, color: ins.color }}>
                      {ins.icon} {ins.msg}
                    </div>
                  ))}
                </div>
              </div>
              
              <div className="p-4 rounded-lg border border-gray-800 bg-gray-900/30">
                <div className="text-[10px] font-mono text-gray-500 uppercase tracking-widest mb-4">Process Correlator Timeline</div>
                <div className="flex items-center gap-2 h-[80px]">
                  <div className="flex-1 flex flex-col items-center justify-center border border-dashed border-gray-700 rounded-lg p-2 bg-black/50 relative">
                    <Terminal size={14} className="text-gray-400 mb-1" />
                    <span className="text-[9px] text-gray-300 font-mono truncate w-full text-center">{processName}</span>
                  </div>
                  <ArrowRight size={14} className="text-gray-600 shrink-0" />
                  <div className="flex-1 flex flex-col items-center justify-center border border-dashed border-gray-700 rounded-lg p-2 bg-black/50">
                    <Zap size={14} className="text-gray-400 mb-1" />
                    <span className="text-[9px] text-gray-300 font-mono text-center leading-tight">Actions<br/>Executed</span>
                  </div>
                  <ArrowRight size={14} className="text-gray-600 shrink-0" />
                  <div className="flex-1 flex flex-col items-center justify-center border border-solid rounded-lg p-2 shadow-lg" style={{ borderColor: `${vColor}50`, backgroundColor: `${vColor}10` }}>
                    <ShieldAlert size={14} style={{ color: vColor }} className="mb-1" />
                    <span className="text-[9px] font-bold uppercase text-center" style={{ color: vColor }}>{result.severity}</span>
                  </div>
                </div>
              </div>
            </div>

            {/* 4. LAYER BREAKDOWN */}
            <div className="p-4 rounded border border-gray-800 bg-gray-900/20">
              <div className="flex items-center justify-between mb-4">
                <div className="text-[10px] font-mono text-gray-500 uppercase tracking-widest">Neural Layer Breakdown</div>
                <div className="text-[9px] text-gray-600">Model Pipeline Architecture V5.2</div>
              </div>
              
              <div className="space-y-3">
                {Object.entries(LAYER_CONFIG).map(([key, cfg]) => {
                  const lr = result.layer_results ? result.layer_results[key] : null;
                  const lscore = lr?.score || 0;
                  const lconf = lr?.confidence || 0.5;
                  
                  return (
                    <div key={key} className="bg-black/40 rounded border border-gray-800 overflow-hidden">
                      <button onClick={() => toggleLayer(key)} className="w-full flex items-center justify-between p-2.5 hover:bg-gray-800/50 transition-colors">
                         <div className="flex items-center gap-3">
                           <div className="p-1 rounded bg-gray-800" style={{ color: cfg.color }}>{cfg.icon}</div>
                           <div className="flex flex-col items-start">
                             <span className="text-xs font-semibold text-gray-200">{cfg.label}</span>
                             <span className="text-[9px] text-gray-500 font-mono">Weight Impact: {(lconf*100).toFixed(0)}%</span>
                           </div>
                         </div>
                         <div className="flex items-center gap-4">
                           <div className="w-32 h-1.5 rounded-full bg-gray-800 overflow-hidden">
                             <motion.div
                               initial={{ width: 0 }}
                               animate={{ width: `${Math.min(100, lscore)}%` }}
                               transition={{ duration: 0.8 }}
                               className="h-full rounded-full"
                               style={{ background: cfg.color, boxShadow: `0 0 8px ${cfg.color}80` }}
                             />
                           </div>
                           <span className="text-xs font-mono font-bold w-6 text-right" style={{ color: lscore > 50 ? cfg.color : '#64748b' }}>
                             {lscore.toFixed(0)}
                           </span>
                           {expandedLayers.has(key) ? <ChevronUp size={12} className="text-gray-600" /> : <ChevronDown size={12} className="text-gray-600" />}
                         </div>
                      </button>
                      
                      <AnimatePresence>
                        {expandedLayers.has(key) && lr && (
                          <motion.div
                            initial={{ height: 0, opacity: 0 }}
                            animate={{ height: 'auto', opacity: 1 }}
                            exit={{ height: 0, opacity: 0 }}
                            className="bg-gray-900/50 border-t border-gray-800 px-3 py-2"
                          >
                            <div className="text-[11px] text-gray-400 leading-relaxed border-l-2 pl-2" style={{ borderColor: `${cfg.color}50` }}>
                              {lr.explanation || "No anomaly factors reached significance threshold for this layer."}
                            </div>
                          </motion.div>
                        )}
                      </AnimatePresence>
                    </div>
                  );
                })}
              </div>
            </div>

          </motion.div>
        )}
      </div>
    </div>
  );
}
