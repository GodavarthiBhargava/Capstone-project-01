import React, { useState } from 'react';
import { Cpu, ChevronDown, ChevronUp, Gauge, Network, Compass, Radiation } from 'lucide-react';

const DIMENSIONS = [
  { icon: Gauge, code: 'S', label: 'Severity (CVSS)', text: 'Intrinsic technical impact as published by the advisory.' },
  { icon: Compass, code: 'C', label: 'Scanner Confidence', text: 'How reliable this particular detection is.' },
  { icon: Radiation, code: 'A', label: 'Asset Criticality', text: 'Business value of the project the finding lives in.' },
  { icon: Network, code: 'E', label: 'Network Exposure', text: 'Reachability of the vulnerable code from untrusted networks.' },
  { icon: Cpu, code: 'T', label: 'Threat Intelligence', text: 'Evidence of public exploits or active weaponisation.' },
];

export const CvssVsRiskExplainer: React.FC = () => {
  const [expanded, setExpanded] = useState(false);

  return (
    <div className="hud px-4 py-3">
      <span className="hud-corners" aria-hidden="true" />

      <div className="flex items-center gap-3">
        <Cpu className="w-4 h-4 text-phos-glow shrink-0" />
        <div className="min-w-0 flex-1">
          <h3 className="text-[13.5px] font-bold uppercase tracking-[0.1em] text-phos-glow glow-soft">
            Context-Aware Prioritization Engine
            <span className="ml-2 px-1.5 py-0.5 text-[11.5px] border border-phos-700 text-phos-500 tracking-wider">
              CVSS vs AI RISK
            </span>
          </h3>
          <p className="text-[13px] text-phos-600 mt-0.5 truncate">
            risk = f(S, C, A, E, T) — theoretical severity re-weighted by operational exploitability
          </p>
        </div>
        <button
          onClick={() => setExpanded((v) => !v)}
          className="flex items-center gap-1 px-2 py-1 border border-phos-700 text-[12px] font-bold uppercase tracking-wider text-phos-500 hover:text-phos-glow hover:border-phos-500 transition-all shrink-0"
        >
          {expanded ? 'collapse' : 'methodology'}
          {expanded ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
        </button>
      </div>

      {expanded && (
        <div className="mt-3 pt-3 border-t border-phos-700/60 grid grid-cols-1 md:grid-cols-5 gap-2">
          {DIMENSIONS.map((dim) => {
            const Icon = dim.icon;
            return (
              <div
                key={dim.code}
                className="border border-phos-700/70 bg-phos-glow/[0.03] p-2.5"
              >
                <div className="flex items-center gap-1.5">
                  <Icon className="w-3 h-3 text-phos-500" />
                  <span className="text-[16px] font-bold text-phos-glow">{dim.code}</span>
                </div>
                <p className="text-[12px] font-bold uppercase tracking-wider text-phos-400 mt-1">
                  {dim.label}
                </p>
                <p className="text-[12.5px] text-phos-600 mt-1 leading-snug">{dim.text}</p>
              </div>
            );
          })}
          <p className="md:col-span-5 text-[12.5px] text-phos-600 leading-relaxed pt-1">
            <span className="text-phos-400 font-bold">Priority bands:</span>{' '}
            CRITICAL ≥ 8.0 · HIGH 6.0–7.9 · MEDIUM 4.0–5.9 · LOW &lt; 4.0. A Random Forest
            regressor trained on these five features produces the continuous score, so a
            theoretically severe CVE buried in an unreachable dev-only path ranks below a
            moderate one on an exposed, business-critical path.
          </p>
        </div>
      )}
    </div>
  );
};
