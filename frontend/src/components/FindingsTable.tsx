import React from 'react';
import {
  Flame,
  AlertOctagon,
  AlertTriangle,
  Info,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Shield,
  Layers,
  FileCode,
  Box,
} from 'lucide-react';
import { FindingResponse, Priority } from '../types/vulnerability';

interface FindingsTableProps {
  findings: FindingResponse[];
  loading: boolean;
  currentPage: number;
  pageSize: number;
  totalFindings: number;
  totalPages: number;
  onPageChange: (page: number) => void;
  onSelectFinding: (finding: FindingResponse) => void;
}

export const FindingsTable: React.FC<FindingsTableProps> = ({
  findings,
  loading,
  currentPage,
  pageSize,
  totalFindings,
  totalPages,
  onPageChange,
  onSelectFinding,
}) => {
  const getPriorityBadge = (priority: Priority) => {
    switch (priority) {
      case 'CRITICAL':
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-bold bg-red-950/80 text-red-400 border border-red-800/60 shadow-sm">
            <Flame className="w-3.5 h-3.5 text-red-500 animate-pulse" />
            CRITICAL
          </span>
        );
      case 'HIGH':
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-bold bg-amber-950/80 text-amber-400 border border-amber-800/60 shadow-sm">
            <AlertOctagon className="w-3.5 h-3.5 text-amber-500" />
            HIGH
          </span>
        );
      case 'MEDIUM':
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-semibold bg-blue-950/80 text-blue-400 border border-blue-800/60 shadow-sm">
            <AlertTriangle className="w-3.5 h-3.5 text-blue-400" />
            MEDIUM
          </span>
        );
      case 'LOW':
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-semibold bg-emerald-950/80 text-emerald-400 border border-emerald-800/60 shadow-sm">
            <Info className="w-3.5 h-3.5 text-emerald-400" />
            LOW
          </span>
        );
    }
  };

  const getScannerBadge = (scanner: string) => {
    switch (scanner.toLowerCase()) {
      case 'trivy':
        return <span className="px-2 py-0.5 rounded text-[11px] font-mono font-medium bg-cyan-950 text-cyan-400 border border-cyan-800/60">trivy</span>;
      case 'npm-audit':
        return <span className="px-2 py-0.5 rounded text-[11px] font-mono font-medium bg-purple-950 text-purple-400 border border-purple-800/60">npm-audit</span>;
      case 'semgrep':
        return <span className="px-2 py-0.5 rounded text-[11px] font-mono font-medium bg-emerald-950 text-emerald-400 border border-emerald-800/60">semgrep</span>;
      case 'trufflehog':
        return <span className="px-2 py-0.5 rounded text-[11px] font-mono font-medium bg-rose-950 text-rose-400 border border-rose-800/60">trufflehog</span>;
      default:
        return <span className="px-2 py-0.5 rounded text-[11px] font-mono font-medium bg-slate-800 text-slate-300">{scanner}</span>;
    }
  };

  const getScorePill = (score: number) => {
    let color = 'from-emerald-500/20 to-emerald-600/10 text-emerald-400 border-emerald-500/30';
    if (score >= 8.0) {
      color = 'from-red-500/30 to-red-700/20 text-red-400 border-red-500/50 glow-critical';
    } else if (score >= 6.0) {
      color = 'from-amber-500/30 to-amber-700/20 text-amber-400 border-amber-500/40 glow-high';
    } else if (score >= 4.0) {
      color = 'from-blue-500/20 to-blue-700/10 text-blue-400 border-blue-500/30';
    }

    return (
      <div className={`px-2.5 py-1 rounded-md bg-gradient-to-r ${color} border font-mono font-bold text-xs inline-flex items-center gap-1`}>
        <span>{score.toFixed(2)}</span>
        <span className="text-[10px] text-slate-400">/10</span>
      </div>
    );
  };

  const startRecord = (currentPage - 1) * pageSize + 1;
  const endRecord = Math.min(currentPage * pageSize, totalFindings);

  return (
    <div className="rounded-xl bg-surface-card border border-surface-border overflow-hidden shadow-lg">
      {/* Table Container */}
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-surface-border bg-slate-900/90 text-xs font-semibold uppercase tracking-wider text-slate-400">
              <th className="py-3.5 px-4">Vulnerability / Finding</th>
              <th className="py-3.5 px-4">Affected Component</th>
              <th className="py-3.5 px-4">Scanner</th>
              <th className="py-3.5 px-4 text-center">Severity</th>
              <th className="py-3.5 px-4 text-center">CVSS</th>
              <th className="py-3.5 px-4 text-center">AI Risk Score</th>
              <th className="py-3.5 px-4 text-center">Priority</th>
              <th className="py-3.5 px-4 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-surface-border text-xs sm:text-sm">
            {loading ? (
              [...Array(10)].map((_, i) => (
                <tr key={i} className="animate-pulse">
                  <td colSpan={8} className="py-4 px-4">
                    <div className="h-5 bg-slate-800/80 rounded w-full" />
                  </td>
                </tr>
              ))
            ) : findings.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-12 text-center text-slate-400">
                  <div className="flex flex-col items-center justify-center gap-2">
                    <Shield className="w-8 h-8 text-slate-600" />
                    <p className="font-semibold text-slate-300">No security findings found</p>
                    <p className="text-xs text-slate-500">
                      Try adjusting your search query, priority filter, or scanner filter.
                    </p>
                  </div>
                </td>
              </tr>
            ) : (
              findings.map((finding) => (
                <tr
                  key={finding.finding_id}
                  onClick={() => onSelectFinding(finding)}
                  className="hover:bg-slate-800/50 transition-colors cursor-pointer group"
                >
                  {/* Vulnerability ID & Title */}
                  <td className="py-3.5 px-4 max-w-xs">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-bold text-cyber-cyan group-hover:text-cyan-300">
                        {finding.vulnerability_id || finding.finding_id}
                      </span>
                      <span className="text-[10px] font-mono text-slate-500">
                        #{finding.id}
                      </span>
                    </div>
                    <div className="text-slate-300 font-medium truncate mt-0.5" title={finding.title}>
                      {finding.title}
                    </div>
                  </td>

                  {/* Component / File */}
                  <td className="py-3.5 px-4 max-w-[200px]">
                    {finding.package_name ? (
                      <div className="flex items-center gap-1.5 text-slate-200">
                        <Box className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                        <span className="font-mono font-medium truncate">
                          {finding.package_name}
                        </span>
                        {finding.package_version && (
                          <span className="text-slate-400 text-xs font-mono">
                            @{finding.package_version}
                          </span>
                        )}
                      </div>
                    ) : finding.file_path ? (
                      <div className="flex items-center gap-1.5 text-slate-300">
                        <FileCode className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                        <span className="font-mono text-xs truncate" title={finding.file_path}>
                          {finding.file_path}:{finding.line_number || 1}
                        </span>
                      </div>
                    ) : (
                      <span className="text-slate-500 italic">Target application</span>
                    )}
                  </td>

                  {/* Scanner */}
                  <td className="py-3.5 px-4">
                    {getScannerBadge(finding.scanner)}
                  </td>

                  {/* Severity */}
                  <td className="py-3.5 px-4 text-center font-mono text-xs font-semibold text-slate-300">
                    {finding.severity}
                  </td>

                  {/* CVSS */}
                  <td className="py-3.5 px-4 text-center font-mono text-xs text-slate-400">
                    {finding.cvss !== null ? (
                      <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-200 font-bold">
                        {finding.cvss.toFixed(1)}
                      </span>
                    ) : (
                      <span className="text-slate-600">—</span>
                    )}
                  </td>

                  {/* AI Risk Score */}
                  <td className="py-3.5 px-4 text-center">
                    {getScorePill(finding.ai_risk_score)}
                  </td>

                  {/* Priority */}
                  <td className="py-3.5 px-4 text-center">
                    {getPriorityBadge(finding.priority)}
                  </td>

                  {/* Action */}
                  <td className="py-3.5 px-4 text-right">
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectFinding(finding);
                      }}
                      className="px-2.5 py-1 rounded bg-slate-800 hover:bg-cyber-blue/20 text-slate-300 hover:text-cyber-cyan border border-slate-700 hover:border-cyber-blue/40 text-xs font-medium transition-colors inline-flex items-center gap-1"
                    >
                      <span>Inspect</span>
                      <ExternalLink className="w-3 h-3" />
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Footer */}
      <div className="p-4 border-t border-surface-border bg-slate-900/60 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs text-slate-400">
        <div>
          {totalFindings > 0 ? (
            <span>
              Showing <strong className="text-slate-200 font-mono">{startRecord}</strong> to{' '}
              <strong className="text-slate-200 font-mono">{endRecord}</strong> of{' '}
              <strong className="text-slate-200 font-mono">{totalFindings}</strong> findings
            </span>
          ) : (
            <span>No records to display</span>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => onPageChange(currentPage - 1)}
            disabled={currentPage <= 1 || loading}
            className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 disabled:pointer-events-none text-slate-200 transition-colors border border-slate-700"
          >
            <ChevronLeft className="w-3.5 h-3.5" />
            <span>Prev</span>
          </button>

          <span className="px-3 py-1 text-slate-300 font-mono font-medium">
            Page {currentPage} of {totalPages || 1}
          </span>

          <button
            onClick={() => onPageChange(currentPage + 1)}
            disabled={currentPage >= totalPages || loading}
            className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 disabled:pointer-events-none text-slate-200 transition-colors border border-slate-700"
          >
            <span>Next</span>
            <ChevronRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </div>
  );
};
