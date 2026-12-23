import React from 'react';
import {
  ChevronLeft,
  ChevronRight,
  Terminal,
  FileCode,
  Box,
  KeyRound,
  Loader2,
} from 'lucide-react';
import { FindingResponse, Priority } from '../types/vulnerability';
import { Panel, Meter, SEV_COLORS } from './ui/Hud';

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

const TYPE_ICONS: Record<string, React.ElementType> = {
  secret: KeyRound,
  sast: FileCode,
  sca: Box,
  vulnerability: Box,
};

const PriorityTag: React.FC<{ priority: Priority }> = ({ priority }) => {
  const color = SEV_COLORS[priority] || SEV_COLORS.INFO;
  return (
    <span
      className="inline-flex items-center gap-1 px-1.5 py-0.5 text-[12px] font-bold uppercase tracking-[0.12em] border"
      style={{ color, borderColor: `${color}66`, background: `${color}12` }}
    >
      <span
        className={`w-1 h-1 ${priority === 'CRITICAL' ? 'animate-pulse' : ''}`}
        style={{ background: color, boxShadow: `0 0 5px ${color}` }}
      />
      {priority}
    </span>
  );
};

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
  const from = totalFindings === 0 ? 0 : (currentPage - 1) * pageSize + 1;
  const to = Math.min(currentPage * pageSize, totalFindings);

  return (
    <Panel
      title="Finding Register"
      icon={Terminal}
      meta={
        <span className="text-[12px] text-phos-600 font-mono uppercase tracking-wider">
          {loading ? 'querying…' : `rows ${from}-${to} / ${totalFindings}`}
        </span>
      }
    >
      <div className="relative overflow-x-auto">
        {loading && (
          <div className="absolute inset-0 z-10 bg-[#04110b]/70 flex items-center justify-center">
            <span className="flex items-center gap-2 text-[13.5px] uppercase tracking-[0.12em] text-phos-glow">
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
              retrieving records
            </span>
          </div>
        )}

        <table className="w-full border-collapse">
          <thead>
            <tr className="border-b border-phos-700/70 bg-phos-glow/[0.04]">
              {['ID / VULNERABILITY', 'COMPONENT', 'ENGINE', 'SEV', 'CVSS', 'AI RISK', 'PRIORITY', ''].map(
                (head, i) => (
                  <th
                    key={head || i}
                    className={[
                      'px-4 py-2.5 text-[12px] font-bold uppercase tracking-[0.1em] text-phos-500',
                      i >= 4 && i <= 5 ? 'text-right' : 'text-left',
                    ].join(' ')}
                  >
                    {head}
                  </th>
                )
              )}
            </tr>
          </thead>

          <tbody>
            {findings.length === 0 && !loading ? (
              <tr>
                <td colSpan={8} className="px-3 py-12 text-center">
                  <p className="text-[13.5px] uppercase tracking-[0.12em] text-phos-600">
                    no records matched
                  </p>
                  <p className="text-[12.5px] text-phos-500 mt-1">
                    adjust the query filters or scan another target
                  </p>
                </td>
              </tr>
            ) : (
              findings.map((finding, index) => {
                const TypeIcon = TYPE_ICONS[finding.finding_type] || Box;
                const riskColor = SEV_COLORS[finding.priority] || SEV_COLORS.INFO;

                return (
                  <tr
                    key={finding.finding_id}
                    onClick={() => onSelectFinding(finding)}
                    className="border-b border-phos-800/60 hover:bg-phos-glow/[0.06] cursor-pointer transition-colors group"
                  >
                    {/* ID / title */}
                    <td className="px-4 py-2.5 max-w-[320px]">
                      <div className="flex items-center gap-1.5">
                        <span className="text-[11.5px] text-phos-500 tabular-nums">
                          {String((currentPage - 1) * pageSize + index + 1).padStart(3, '0')}
                        </span>
                        <span className="text-[13px] font-bold text-phos-glow truncate glow-soft">
                          {finding.vulnerability_id || finding.finding_id}
                        </span>
                      </div>
                      <p className="text-[13px] text-phos-400 truncate mt-0.5 group-hover:text-phos-200">
                        {finding.title}
                      </p>
                      {finding.file_path && (
                        <p className="text-[11.5px] text-phos-500 truncate mt-0.5">
                          {finding.file_path}
                          {finding.line_number ? `:${finding.line_number}` : ''}
                        </p>
                      )}
                    </td>

                    {/* Component */}
                    <td className="px-4 py-2.5 max-w-[180px]">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <TypeIcon className="w-3 h-3 text-phos-600 shrink-0" />
                        <span className="text-[13px] text-phos-300 truncate">
                          {finding.package_name || finding.asset_name || '—'}
                        </span>
                      </div>
                      {finding.package_version && (
                        <span className="text-[11.5px] text-phos-500 ml-4.5">
                          @{finding.package_version}
                        </span>
                      )}
                    </td>

                    {/* Engine */}
                    <td className="px-4 py-2.5">
                      <span className="text-[12px] uppercase tracking-wider px-1.5 py-0.5 border border-phos-700 text-phos-400">
                        {finding.scanner}
                      </span>
                    </td>

                    {/* Severity */}
                    <td className="px-4 py-2.5">
                      <span
                        className="text-[12px] font-bold uppercase"
                        style={{ color: SEV_COLORS[finding.severity.toUpperCase()] || SEV_COLORS.INFO }}
                      >
                        {finding.severity}
                      </span>
                    </td>

                    {/* CVSS */}
                    <td className="px-4 py-2.5 text-right">
                      <span className="text-[13.5px] font-bold text-phos-500 tabular-nums">
                        {finding.cvss != null ? finding.cvss.toFixed(1) : '—'}
                      </span>
                    </td>

                    {/* AI risk */}
                    <td className="px-4 py-2.5 text-right w-[96px]">
                      <span
                        className="text-[14.5px] font-bold tabular-nums"
                        style={{ color: riskColor, textShadow: `0 0 8px ${riskColor}55` }}
                      >
                        {finding.ai_risk_score.toFixed(2)}
                      </span>
                      <Meter
                        value={finding.ai_risk_score}
                        max={10}
                        color={riskColor}
                        className="mt-1 !h-1"
                      />
                    </td>

                    {/* Priority */}
                    <td className="px-4 py-2.5">
                      <PriorityTag priority={finding.priority} />
                    </td>

                    {/* Inspect */}
                    <td className="px-4 py-2.5 text-right">
                      <span className="text-[12px] uppercase tracking-wider text-phos-500 group-hover:text-phos-glow transition-colors">
                        inspect →
                      </span>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      {totalPages > 1 && (
        <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-t border-phos-700/70">
          <span className="text-[12.5px] uppercase tracking-wider text-phos-600">
            page <span className="text-phos-glow font-bold">{currentPage}</span> of {totalPages}
          </span>

          <div className="flex items-center gap-1">
            <PageButton
              disabled={currentPage <= 1}
              onClick={() => onPageChange(currentPage - 1)}
              label="Previous page"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
            </PageButton>

            {buildPageWindow(currentPage, totalPages).map((page, i) =>
              page === '…' ? (
                <span key={`gap-${i}`} className="px-1.5 text-[12.5px] text-phos-500">
                  …
                </span>
              ) : (
                <button
                  key={page}
                  onClick={() => onPageChange(page as number)}
                  aria-current={page === currentPage ? 'page' : undefined}
                  className={[
                    'min-w-[26px] px-1.5 py-1 text-[12.5px] font-bold border transition-all',
                    page === currentPage
                      ? 'border-phos-glow text-phos-glow bg-phos-glow/10 shadow-phos'
                      : 'border-phos-700 text-phos-500 hover:text-phos-glow hover:border-phos-500',
                  ].join(' ')}
                >
                  {page}
                </button>
              )
            )}

            <PageButton
              disabled={currentPage >= totalPages}
              onClick={() => onPageChange(currentPage + 1)}
              label="Next page"
            >
              <ChevronRight className="w-3.5 h-3.5" />
            </PageButton>
          </div>
        </div>
      )}
    </Panel>
  );
};

const PageButton: React.FC<{
  disabled: boolean;
  onClick: () => void;
  label: string;
  children: React.ReactNode;
}> = ({ disabled, onClick, label, children }) => (
  <button
    onClick={onClick}
    disabled={disabled}
    aria-label={label}
    className="p-1 border border-phos-700 text-phos-500 hover:text-phos-glow hover:border-phos-500 transition-all disabled:opacity-30 disabled:cursor-not-allowed"
  >
    {children}
  </button>
);

/** Compact page window: 1 … 4 5 [6] 7 8 … 20 */
function buildPageWindow(current: number, total: number): Array<number | '…'> {
  if (total <= 7) return Array.from({ length: total }, (_, i) => i + 1);
  const pages: Array<number | '…'> = [1];
  const start = Math.max(2, current - 1);
  const end = Math.min(total - 1, current + 1);
  if (start > 2) pages.push('…');
  for (let p = start; p <= end; p += 1) pages.push(p);
  if (end < total - 1) pages.push('…');
  pages.push(total);
  return pages;
}
