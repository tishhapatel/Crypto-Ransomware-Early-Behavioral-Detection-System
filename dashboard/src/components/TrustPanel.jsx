import React, { useState, useEffect } from 'react';
import { AnimatePresence } from 'framer-motion';
// eslint-disable-next-line no-unused-vars
import { motion } from 'framer-motion';
import { ShieldCheck, Plus, Trash2, Download, Upload, Search, X } from 'lucide-react';

const STORAGE_KEY = 'ransomguard_trust_allowlist';

function loadAllowlist() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : [];
  } catch { return []; }
}

function saveAllowlist(list) {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(list)); } catch { /* ignore */ }
}

export default function TrustPanel() {
  const [rules, setRules] = useState(() => loadAllowlist());
  const [newType, setNewType] = useState('process');
  const [newValue, setNewValue] = useState('');
  const [newReason, setNewReason] = useState('');
  const [searchTerm, setSearchTerm] = useState('');
  const [showImport, setShowImport] = useState(false);
  const [importText, setImportText] = useState('');

  useEffect(() => { saveAllowlist(rules); }, [rules]);

  const addRule = () => {
    if (!newValue.trim()) return;
    const rule = {
      id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
      type: newType,
      value: newValue.trim(),
      reason: newReason.trim() || 'No reason specified',
      created: new Date().toISOString(),
      hits: 0,
    };
    setRules(prev => [rule, ...prev]);
    setNewValue('');
    setNewReason('');
  };

  const removeRule = (id) => {
    setRules(prev => prev.filter(r => r.id !== id));
  };

  const exportRules = () => {
    const blob = new Blob([JSON.stringify(rules, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ransomguard_allowlist_${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const importRules = () => {
    try {
      const imported = JSON.parse(importText);
      if (!Array.isArray(imported)) return;
      const validRules = imported.filter(r => r.type && r.value).map(r => ({
        ...r,
        id: r.id || Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
        created: r.created || new Date().toISOString(),
        hits: r.hits || 0,
      }));
      setRules(prev => [...validRules, ...prev]);
      setImportText('');
      setShowImport(false);
    } catch { /* invalid JSON */ }
  };

  const filtered = searchTerm
    ? rules.filter(r => r.value.toLowerCase().includes(searchTerm.toLowerCase()) || r.reason.toLowerCase().includes(searchTerm.toLowerCase()))
    : rules;

  const typeConfig = {
    process: { label: 'Process Name', color: '#00e5ff', placeholder: 'e.g. notepad.exe' },
    path: { label: 'File Path', color: '#00e676', placeholder: 'e.g. C:\\Windows\\System32\\*' },
    hash: { label: 'File Hash', color: '#ff9100', placeholder: 'e.g. sha256:abc123...' },
    pid: { label: 'Process ID', color: '#d500f9', placeholder: 'e.g. 1234' },
  };

  const countByType = {};
  rules.forEach(r => { countByType[r.type] = (countByType[r.type] || 0) + 1; });

  return (
    <div className="space-y-4">
      {/* Header */}
      <motion.div initial={{ opacity: 0, y: -8 }} animate={{ opacity: 1, y: 0 }} className="flex items-center gap-3">
        <div className="w-10 h-10 rounded-xl flex items-center justify-center" style={{ background: 'rgba(0, 230, 118, 0.06)', border: '1px solid rgba(0, 230, 118, 0.15)' }}>
          <ShieldCheck size={20} style={{ color: '#00e676' }} />
        </div>
        <div>
          <h2 className="text-lg font-semibold tracking-wider uppercase text-white">Trust & Allowlist</h2>
          <div className="flex items-center gap-2">
            <div className="w-6 h-px" style={{ background: 'linear-gradient(90deg, rgba(0,230,118,0.6), transparent)' }} />
            <p className="text-[10px] text-gray-500 font-mono uppercase tracking-wider">Suppression Rules & False Positive Management</p>
          </div>
        </div>
      </motion.div>

      {/* Summary */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <div className="p-3 rounded-lg" style={{ background: '#111827', border: '1px solid #1e293b' }}>
          <div className="text-[10px] text-gray-500 uppercase">Total Rules</div>
          <div className="text-xl font-black font-mono text-white">{rules.length}</div>
        </div>
        {Object.entries(typeConfig).map(([type, cfg]) => (
          <div key={type} className="p-3 rounded-lg" style={{ background: '#111827', border: '1px solid #1e293b' }}>
            <div className="text-[10px] text-gray-500 uppercase">{cfg.label}</div>
            <div className="text-xl font-black font-mono" style={{ color: cfg.color }}>{countByType[type] || 0}</div>
          </div>
        ))}
      </div>

      {/* Add Rule */}
      <div className="p-4 rounded-lg" style={{ background: '#111827', border: '1px solid #1e293b' }}>
        <div className="text-[10px] text-gray-500 uppercase tracking-wider mb-3">Add Trust Rule</div>
        <div className="flex flex-wrap gap-3">
          <select
            value={newType}
            onChange={e => setNewType(e.target.value)}
            className="bg-cyber-dark border border-cyber-border rounded px-3 py-2 text-xs outline-none focus:border-cyber-primary"
          >
            {Object.entries(typeConfig).map(([type, cfg]) => (
              <option key={type} value={type}>{cfg.label}</option>
            ))}
          </select>
          <input
            value={newValue}
            onChange={e => setNewValue(e.target.value)}
            placeholder={typeConfig[newType]?.placeholder || 'Value'}
            className="flex-1 bg-cyber-dark border border-cyber-border rounded px-3 py-2 text-xs outline-none focus:border-cyber-primary min-w-[200px]"
            onKeyDown={e => e.key === 'Enter' && addRule()}
          />
          <input
            value={newReason}
            onChange={e => setNewReason(e.target.value)}
            placeholder="Reason (optional)"
            className="flex-1 bg-cyber-dark border border-cyber-border rounded px-3 py-2 text-xs outline-none focus:border-cyber-primary min-w-[150px]"
            onKeyDown={e => e.key === 'Enter' && addRule()}
          />
          <button
            onClick={addRule}
            disabled={!newValue.trim()}
            className="px-4 py-2 bg-cyber-primary/10 border border-cyber-primary text-cyber-primary rounded text-xs font-bold hover:bg-cyber-primary/20 disabled:opacity-40 flex items-center gap-1.5"
          >
            <Plus size={12} /> Add
          </button>
        </div>
      </div>

      {/* Toolbar */}
      <div className="flex gap-3 items-center p-3 rounded-lg" style={{ background: '#111827', border: '1px solid #1e293b' }}>
        <div className="relative flex-1 max-w-xs">
          <Search size={12} className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
          <input
            value={searchTerm}
            onChange={e => setSearchTerm(e.target.value)}
            placeholder="Search rules…"
            className="w-full bg-cyber-dark border border-cyber-border rounded pl-8 pr-3 py-1.5 text-xs outline-none focus:border-cyber-primary"
          />
        </div>
        <button
          onClick={exportRules}
          disabled={rules.length === 0}
          className="px-3 py-1.5 text-xs border border-cyber-border text-gray-400 rounded hover:border-cyber-primary hover:text-white flex items-center gap-1.5 disabled:opacity-40"
        >
          <Download size={12} /> Export JSON
        </button>
        <button
          onClick={() => setShowImport(!showImport)}
          className="px-3 py-1.5 text-xs border border-cyber-border text-gray-400 rounded hover:border-cyber-primary hover:text-white flex items-center gap-1.5"
        >
          <Upload size={12} /> Import
        </button>
      </div>

      {/* Import panel */}
      <AnimatePresence>
        {showImport && (
          <motion.div
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: 'auto' }}
            exit={{ opacity: 0, height: 0 }}
            className="rounded-lg overflow-hidden"
            style={{ background: '#111827', border: '1px solid #1e293b' }}
          >
            <div className="p-4">
              <div className="text-[10px] text-gray-500 uppercase tracking-wider mb-2">Paste Allowlist JSON</div>
              <textarea
                value={importText}
                onChange={e => setImportText(e.target.value)}
                className="w-full bg-cyber-dark text-xs text-gray-300 font-mono p-3 outline-none resize-none rounded border border-cyber-border"
                rows={5}
                placeholder='[{"type": "process", "value": "notepad.exe", "reason": "Safe"}]'
              />
              <div className="flex gap-2 mt-2">
                <button onClick={importRules} className="px-3 py-1.5 text-xs bg-cyber-primary/10 border border-cyber-primary text-cyber-primary rounded hover:bg-cyber-primary/20">
                  Import Rules
                </button>
                <button onClick={() => setShowImport(false)} className="px-3 py-1.5 text-xs border border-cyber-border text-gray-400 rounded hover:border-cyber-primary">
                  Cancel
                </button>
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Rules List */}
      <div className="rounded-lg overflow-hidden" style={{ background: '#111827', border: '1px solid #1e293b' }}>
        <div className="overflow-auto" style={{ maxHeight: '50vh' }}>
          <table className="min-w-full text-xs">
            <thead className="sticky top-0" style={{ background: '#111827' }}>
              <tr className="text-left text-gray-500">
                <th className="px-3 py-2 border-b" style={{ borderColor: '#1e293b' }}>Type</th>
                <th className="px-3 py-2 border-b" style={{ borderColor: '#1e293b' }}>Value</th>
                <th className="px-3 py-2 border-b" style={{ borderColor: '#1e293b' }}>Reason</th>
                <th className="px-3 py-2 border-b" style={{ borderColor: '#1e293b' }}>Created</th>
                <th className="px-3 py-2 border-b" style={{ borderColor: '#1e293b' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map(rule => {
                const cfg = typeConfig[rule.type] || typeConfig.process;
                return (
                  <tr key={rule.id} className="border-b hover:bg-white/2" style={{ borderColor: '#1e293b20' }}>
                    <td className="px-3 py-2">
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase"
                        style={{ color: cfg.color, background: `${cfg.color}12`, border: `1px solid ${cfg.color}25` }}>
                        {rule.type}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-gray-300">{rule.value}</td>
                    <td className="px-3 py-2 text-gray-400">{rule.reason}</td>
                    <td className="px-3 py-2 text-gray-500 whitespace-nowrap font-mono">
                      {rule.created ? new Date(rule.created).toLocaleDateString() : '-'}
                    </td>
                    <td className="px-3 py-2">
                      <button
                        onClick={() => removeRule(rule.id)}
                        className="p-1 rounded hover:bg-cyber-danger/10 text-gray-500 hover:text-cyber-danger transition-all"
                      >
                        <Trash2 size={12} />
                      </button>
                    </td>
                  </tr>
                );
              })}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan="5" className="px-3 py-8 text-center text-gray-500">
                    {rules.length === 0 ? 'No trust rules yet. Add processes or paths above to suppress false positives.' : 'No rules match your search.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
