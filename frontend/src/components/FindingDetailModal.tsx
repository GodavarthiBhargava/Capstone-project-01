import React from 'react';
import {
  X,
  Shield,
  Cpu,
  Flame,
  AlertOctagon,
  AlertTriangle,
  Info,
  ExternalLink,
  Layers,
  Network,
  Compass,
  FileCode,
  Box,
  Hash,
  Activity,
  CheckCircle,
} from 'lucide-react';
import { FindingResponse, Priority } from '../types/vulnerability';

interface FindingDetailModalProps {
  finding: FindingResponse | null;
  onClose: () => void;
}

export const FindingDetailModal: React.FC<FindingDetailModalProps> = ({ finding, onClose }) => {
  if (!finding) return null;

  const getPriorityBadge = (priority: Priority) => {
    switch (priority) {
      case 'CRITICAL':
        return (
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-bold bg-red-950 text-red-400 border border-red-800 shadow-sm">
            <Flame className="w-4 h-4 text-red-500 animate-pulse" />
            CRITICAL PRIORITY
          </span>
        );
      case 'HIGH':
        return (
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-bold bg-amber-950 text-amber-400 border border-amber-800 shadow-sm">
            <AlertOctagon className="w-4 h-4 text-amber-500" />
            HIGH PRIORITY
          </span>
        );
      case 'MEDIUM':
        return (
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-semibold bg-blue-950 text-blue-400 border border-blue-800 shadow-sm">
            <AlertTriangle className="w-4 h-4 text-blue-400" />
            MEDIUM PRIORITY
          </span>
        );
      case 'LOW':
        return (
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-semibold bg-emerald-950 text-emerald-400 border border-emerald-800 shadow-sm">
            <Info className="w-4 h-4 text-emerald-400" />
            LOW PRIORITY
          </span>
        );
    }
  };

  return (
    <div className="fixed inset-0 z-50 overflow-y-auto bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 sm:p-6 animate-in fade-in duration-200">
      <div
        className="relative w-full max-w-4xl bg-surface border border-surface-border rounded-2xl shadow-2xl overflow-hidden my-8"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Modal Header */}
        <div className="flex items-start justify-between p-5 border-b border-surface-border bg-slate-900/90">
          <div className="space-y-1.5 pr-6">
            <div className="flex items-center flex-wrap gap-2.5">
              <span className="font-mono text-sm font-bold text-cyber-cyan">
                {finding.vulnerability_id || finding.finding_id}
              </span>
              <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-slate-800 text-slate-400 border border-slate-700">
                Finding ID: {finding.finding_id}
              </span>
              {getPriorityBadge(finding.priority)}
              <span className="px-2 py-0.5 rounded text-[11px] font-mono uppercase bg-slate-800 text-slate-300">
                Scanner: {finding.scanner}
              </span>
            </div>
            <h2 className="text-lg font-bold text-white leading-snug">
              {finding.title}
            </h2>
          </div>

          <button
            onClick={onClose}
            className="p-2 rounded-lg bg-slate-800/80 hover:bg-slate-700 text-slate-400 hover:text-white transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-6 space-y-6 max-h-[75vh] overflow-y-auto">
          {/* Risk Scoring Comparison Card: CVSS vs AI Risk Score */}
          <div className="rounded-xl border border-cyber-purple/30 bg-gradient-to-r from-purple-950/20 via-surface-card to-blue-950/20 p-4">
            <h3 className="text-xs font-bold uppercase tracking-wider text-cyber-purple flex items-center gap-1.5 mb-3">
              <Cpu className="w-4 h-4" />
              Intelligent Risk Engine Evaluation
            </h3>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              {/* CVSS Box */}
              <div className="p-3 rounded-lg bg-slate-900/90 border border-slate-800">
                <span className="text-[11px] text-slate-400 block font-semibold">Baseline CVSS</span>
                <div className="text-2xl font-bold font-mono text-cyber-blue mt-1">
                  {finding.cvss !== null ? finding.cvss.toFixed(1) : 'N/A'}
                  <span className="text-xs text-slate-500 font-normal"> / 10.0</span>
                </div>
                <span className="text-[10px] text-slate-400 block mt-1">Intrinsic Severity (Static)</span>
              </div>

              {/* AI Risk Score Box */}
              <div className="p-3 rounded-lg bg-slate-900/90 border border-cyber-purple/40">
                <span className="text-[11px] text-cyber-purple block font-semibold">AI Risk Score</span>
                <div className="text-2xl font-bold font-mono text-white mt-1">
                  {finding.ai_risk_score.toFixed(2)}
                  <span className="text-xs text-slate-500 font-normal"> / 10.0</span>
                </div>
                <span className="text-[10px] text-cyber-purple block mt-1">Context-Aware Operational Risk</span>
              </div>

              {/* Priority Outcome Box */}
              <div className="p-3 rounded-lg bg-slate-900/90 border border-slate-800">
                <span className="text-[11px] text-slate-400 block font-semibold">Remediation Priority</span>
                <div className="mt-1">
                  {getPriorityBadge(finding.priority)}
                </div>
                <span className="text-[10px] text-slate-400 block mt-1">Status: {finding.status.toUpperCase()}</span>
              </div>
            </div>

            {/* 4 Context Dimensions */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mt-3 pt-3 border-t border-slate-800/80 text-xs">
              <div className="flex items-center gap-2">
                <Compass className="w-3.5 h-3.5 text-cyan-400" />
                <div>
                  <div className="text-slate-400 text-[10px]">Confidence</div>
                  <div className="font-mono font-bold text-slate-200">
                    {finding.scanner_confidence !== null ? `${(finding.scanner_confidence * 100).toFixed(0)}%` : '90%'}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <Layers className="w-3.5 h-3.5 text-amber-400" />
                <div>
                  <div className="text-slate-400 text-[10px]">Asset Criticality</div>
                  <div className="font-mono font-bold text-slate-200">
                    {finding.asset_criticality !== null ? `${(finding.asset_criticality * 10).toFixed(1)}/10` : '5.0/10'}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <Network className="w-3.5 h-3.5 text-red-400" />
                <div>
                  <div className="text-slate-400 text-[10px]">Network Exposure</div>
                  <div className="font-mono font-bold text-slate-200">
                    {finding.network_exposure !== null ? `${(finding.network_exposure * 100).toFixed(0)}%` : '30%'}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <Activity className="w-3.5 h-3.5 text-purple-400" />
                <div>
                  <div className="text-slate-400 text-[10px]">Threat Intel</div>
                  <div className="font-mono font-bold text-slate-200">
                    {finding.threat_intelligence !== null ? `${(finding.threat_intelligence * 100).toFixed(0)}%` : '80%'}
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Description */}
          <div className="space-y-2">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">
              Vulnerability Description
            </h3>
            <div className="p-3.5 rounded-xl bg-slate-900/60 border border-surface-border text-slate-300 text-xs sm:text-sm leading-relaxed">
              {finding.description || 'No detailed description provided by the scanner.'}
            </div>
          </div>

          {/* Target & Package Location Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            {/* Component / Package */}
            <div className="p-3.5 rounded-xl bg-slate-900/60 border border-surface-border space-y-2">
              <h4 className="font-bold text-slate-300 flex items-center gap-1.5 uppercase text-[11px] tracking-wider">
                <Box className="w-3.5 h-3.5 text-cyber-cyan" /> Affected Component
              </h4>
              <div className="space-y-1">
                <div className="flex justify-between">
                  <span className="text-slate-400">Package:</span>
                  <span className="font-mono font-bold text-slate-200">{finding.package_name || 'N/A'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Version:</span>
                  <span className="font-mono text-slate-300">{finding.package_version || 'N/A'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Ecosystem:</span>
                  <span className="font-mono text-slate-300">{finding.package_ecosystem || 'N/A'}</span>
                </div>
              </div>
            </div>

            {/* Target Asset & File Location */}
            <div className="p-3.5 rounded-xl bg-slate-900/60 border border-surface-border space-y-2">
              <h4 className="font-bold text-slate-300 flex items-center gap-1.5 uppercase text-[11px] tracking-wider">
                <FileCode className="w-3.5 h-3.5 text-cyber-blue" /> Target & Location
              </h4>
              <div className="space-y-1">
                <div className="flex justify-between">
                  <span className="text-slate-400">Target Asset:</span>
                  <span className="font-mono text-slate-200">{finding.asset_name || 'juice-shop'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Asset Type:</span>
                  <span className="font-mono text-slate-300">{finding.asset_type || 'container'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Source Path:</span>
                  <span className="font-mono text-slate-300 truncate max-w-[200px]" title={finding.file_path || 'N/A'}>
                    {finding.file_path || 'N/A'}:{finding.line_number || 1}
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* CWE Tags */}
          {finding.cwe && finding.cwe.length > 0 && (
            <div className="space-y-2">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">
                Common Weakness Enumerations (CWE)
              </h3>
              <div className="flex flex-wrap gap-2">
                {finding.cwe.map((cweId) => (
                  <span
                    key={cweId}
                    className="px-2.5 py-1 rounded-md bg-slate-800 text-slate-200 font-mono text-xs border border-slate-700 font-semibold"
                  >
                    {cweId}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* References */}
          {finding.references && finding.references.length > 0 && (
            <div className="space-y-2">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">
                Security Advisories & References
              </h3>
              <div className="max-h-36 overflow-y-auto space-y-1 pr-1">
                {finding.references.map((refUrl, idx) => (
                  <a
                    key={idx}
                    href={refUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="flex items-center gap-1.5 text-xs font-mono text-cyber-blue hover:text-cyan-300 hover:underline truncate py-0.5"
                  >
                    <ExternalLink className="w-3 h-3 shrink-0" />
                    <span className="truncate">{refUrl}</span>
                  </a>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Modal Footer */}
        <div className="p-4 border-t border-surface-border bg-slate-900/90 flex items-center justify-between">
          <div className="text-[11px] text-slate-400 font-mono">
            First Discovered: {new Date(finding.created_at).toLocaleString()}
          </div>
          <button
            onClick={onClose}
            className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium transition-colors border border-slate-700"
          >
            Close Inspector
          </button>
        </div>
      </div>
    </div>
  );
};
