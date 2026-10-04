import React, { useState } from 'react';
import { Cpu, ShieldCheck, ChevronDown, ChevronUp, Layers, Compass, Network, AlertCircle } from 'lucide-react';

export const CvssVsRiskExplainer: React.FC = () => {
  const [expanded, setExpanded] = useState<boolean>(false);

  return (
    <div className="rounded-xl border border-surface-border bg-gradient-to-r from-surface-card via-surface-card to-slate-900/60 p-4 shadow-md transition-all">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-cyber-purple/15 text-cyber-purple border border-cyber-purple/30">
            <Cpu className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-sm font-bold text-white flex items-center gap-2">
              Context-Aware Prioritization Engine
              <span className="text-[10px] uppercase font-mono px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                CVSS vs AI Risk Score
              </span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Distinguishing theoretical vulnerability severity from real-world operational exploitability.
            </p>
          </div>
        </div>

        <button
          onClick={() => setExpanded(!expanded)}
          className="flex items-center gap-1 text-xs text-cyber-cyan hover:text-cyan-300 font-medium px-2.5 py-1 rounded bg-slate-800/80 hover:bg-slate-700/80 transition-colors"
        >
          <span>{expanded ? 'Collapse Architecture' : 'View Methodology'}</span>
          {expanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
        </button>
      </div>

      {expanded && (
        <div className="mt-4 pt-4 border-t border-surface-border grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          {/* CVSS Side */}
          <div className="p-3.5 rounded-lg bg-slate-900/80 border border-slate-800 space-y-2">
            <div className="flex items-center gap-2 text-cyber-blue font-bold">
              <ShieldCheck className="w-4 h-4" />
              <span>Baseline CVSS (Intrinsic Severity)</span>
            </div>
            <p className="text-slate-300 leading-relaxed">
              Measures the theoretical flaw severity under standardized conditions in isolation. CVSS does not know if
              the affected library is network-exposed, deployed in production, or whether an active weaponized exploit
              exists in the wild.
            </p>
            <div className="pt-2 text-slate-400 font-mono text-[11px] flex items-center gap-2">
              <span className="px-1.5 py-0.5 bg-slate-800 rounded">Static Metric</span>
              <span>Calculated once at CVE disclosure</span>
            </div>
          </div>

          {/* AI Risk Score Side */}
          <div className="p-3.5 rounded-lg bg-slate-900/80 border border-cyber-purple/30 space-y-2">
            <div className="flex items-center gap-2 text-cyber-purple font-bold">
              <Cpu className="w-4 h-4" />
              <span>AI Risk Score (Operational Priority)</span>
            </div>
            <p className="text-slate-300 leading-relaxed">
              Synthesized by our Random Forest Regressor (<span className="text-cyber-purple font-mono font-semibold">R² = 0.9956</span>)
              using multi-dimensional contextual vectors:
            </p>
            <div className="grid grid-cols-2 gap-2 text-[11px] text-slate-300 font-mono pt-1">
              <div className="flex items-center gap-1.5">
                <Compass className="w-3 h-3 text-cyan-400" />
                <span>Scanner Confidence (0–1.0)</span>
              </div>
              <div className="flex items-center gap-1.5">
                <Layers className="w-3 h-3 text-amber-400" />
                <span>Asset Criticality (0–10.0)</span>
              </div>
              <div className="flex items-center gap-1.5">
                <Network className="w-3 h-3 text-red-400" />
                <span>Network Exposure (0–1.0)</span>
              </div>
              <div className="flex items-center gap-1.5">
                <AlertCircle className="w-3 h-3 text-purple-400" />
                <span>Threat Intelligence (0–1.0)</span>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
