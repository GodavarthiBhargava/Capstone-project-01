import React from 'react';
import {
  History,
  CheckCircle2,
  XCircle,
  Loader2,
  Trash2,
  Eye,
  LayoutGrid,
} from 'lucide-react';
import { ScanJobSummary, isTerminal } from '../../types/scan';
import { Panel, SEV_COLORS } from '../ui/Hud';

interface ScanHistoryProps {
  scans: ScanJobSummary[];
  activeScanId: string | null;
  onOpen: (scanId: string) => void;
  onViewDashboard: (asset: string) => void;
  onDelete: (scanId: string) => void;
  deletingId: string | null;
}

const relativeTime = (iso: string): string => {
  try {
    const ts = new Date(iso.endsWith('Z') || iso.includes('+') ? iso : `${iso}Z`).getTime();
    const minutes = Math.round((Date.now() - ts) / 60000);
    if (minutes < 1) return 'now';
    if (minutes < 60) return `${minutes}m`;
    const hours = Math.round(minutes / 60);
    if (hours < 24) return `${hours}h`;
    return `${Math.round(hours / 24)}d`;
  } catch {
    return '—';
  }
};

const StatusCell: React.FC<{ status: string }> = ({ status }) => {
  if (status === 'completed') {
    return (
      <span className="inline-flex items-center gap-1 text-[12px] font-bold uppercase tracking-wider text-phos-glow">
        <CheckCircle2 className="w-3 h-3" /> complete
      </span>
    );
  }
  if (status === 'failed') {
    return (
      <span
        className="inline-flex items-center gap-1 text-[12px] font-bold uppercase tracking-wider"
        style={{ color: '#ff4d6d' }}
      >
        <XCircle className="w-3 h-3" /> failed
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 text-[12px] font-bold uppercase tracking-wider text-phos-300">
      <Loader2 className="w-3 h-3 animate-spin" /> {status}
    </span>
  );
};

export const ScanHistory: React.FC<ScanHistoryProps> = ({
  scans,
  activeScanId,
  onOpen,
  onViewDashboard,
  onDelete,
  deletingId,
}) => (
  <Panel
    title="Scan Log"
    icon={History}
    meta={
      <span className="text-[12px] text-phos-600 uppercase tracking-wider">
        {scans.length} record{scans.length === 1 ? '' : 's'}
      </span>
    }
  >
    {scans.length === 0 ? (
      <div className="px-4 py-10 text-center">
        <p className="text-[13.5px] uppercase tracking-[0.12em] text-phos-600">no scans recorded</p>
        <p className="text-[12.5px] text-phos-500 mt-1">
          supply a repository URL above to begin
        </p>
      </div>
    ) : (
      <div className="overflow-x-auto">
        <table className="w-full border-collapse">
          <thead>
            <tr className="border-b border-phos-700/70 bg-phos-glow/[0.04]">
              {['TARGET', 'STATUS', 'TOTAL', 'CRIT', 'HIGH', 'MED', 'LOW', 'RISK', 'AGE', ''].map(
                (head, i) => (
                  <th
                    key={head || i}
                    className={[
                      'px-4 py-2.5 text-[11.5px] font-bold uppercase tracking-[0.1em] text-phos-500',
                      i >= 2 && i <= 7 ? 'text-right' : 'text-left',
                    ].join(' ')}
                  >
                    {head}
                  </th>
                )
              )}
            </tr>
          </thead>
          <tbody>
            {scans.map((scan) => (
              <tr
                key={scan.scan_id}
                className={[
                  'border-b border-phos-800/60 hover:bg-phos-glow/[0.06] transition-colors',
                  activeScanId === scan.scan_id ? 'bg-phos-glow/[0.08]' : '',
                ].join(' ')}
              >
                <td className="px-4 py-2.5">
                  <p className="text-[13px] font-bold text-phos-200 uppercase tracking-wider">
                    {scan.repo_name}
                  </p>
                  <p className="text-[11.5px] text-phos-500 truncate max-w-[240px]">
                    {scan.repo_url.replace('https://', '')}
                    {scan.branch ? ` · ${scan.branch}` : ''}
                  </p>
                </td>
                <td className="px-4 py-2.5">
                  <StatusCell status={scan.status} />
                  {scan.status === 'failed' && scan.error && (
                    <p className="text-[11px] mt-0.5 max-w-[180px] truncate" style={{ color: '#ffa8bb' }}>
                      {scan.error}
                    </p>
                  )}
                </td>
                <td className="px-4 py-2.5 text-right text-[13.5px] font-bold text-phos-200 tabular-nums">
                  {scan.total_findings}
                </td>
                <td className="px-4 py-2.5 text-right text-[13.5px] font-bold tabular-nums" style={{ color: SEV_COLORS.CRITICAL }}>
                  {scan.critical_count}
                </td>
                <td className="px-4 py-2.5 text-right text-[13.5px] font-bold tabular-nums" style={{ color: SEV_COLORS.HIGH }}>
                  {scan.high_count}
                </td>
                <td className="px-4 py-2.5 text-right text-[13.5px] font-bold tabular-nums" style={{ color: SEV_COLORS.MEDIUM }}>
                  {scan.medium_count}
                </td>
                <td className="px-4 py-2.5 text-right text-[13.5px] font-bold tabular-nums" style={{ color: SEV_COLORS.LOW }}>
                  {scan.low_count}
                </td>
                <td className="px-4 py-2.5 text-right text-[13.5px] font-bold text-phos-300 tabular-nums">
                  {scan.average_risk_score ? scan.average_risk_score.toFixed(2) : '—'}
                </td>
                <td className="px-4 py-2.5 text-[12px] text-phos-500 whitespace-nowrap">
                  {relativeTime(scan.created_at)}
                </td>
                <td className="px-4 py-2.5">
                  <div className="flex items-center justify-end gap-1">
                    <IconButton title="Open scan detail" onClick={() => onOpen(scan.scan_id)}>
                      <Eye className="w-3 h-3" />
                    </IconButton>
                    {scan.status === 'completed' && scan.total_findings > 0 && (
                      <IconButton
                        title="Open this project's dashboard"
                        onClick={() => onViewDashboard(scan.repo_name)}
                      >
                        <LayoutGrid className="w-3 h-3" />
                      </IconButton>
                    )}
                    <IconButton
                      title="Delete scan and its findings"
                      danger
                      disabled={!isTerminal(scan.status) || deletingId === scan.scan_id}
                      onClick={() => onDelete(scan.scan_id)}
                    >
                      {deletingId === scan.scan_id ? (
                        <Loader2 className="w-3 h-3 animate-spin" />
                      ) : (
                        <Trash2 className="w-3 h-3" />
                      )}
                    </IconButton>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    )}
  </Panel>
);

const IconButton: React.FC<{
  title: string;
  onClick: () => void;
  disabled?: boolean;
  danger?: boolean;
  children: React.ReactNode;
}> = ({ title, onClick, disabled = false, danger = false, children }) => (
  <button
    title={title}
    aria-label={title}
    onClick={onClick}
    disabled={disabled}
    className={[
      'p-1 border transition-all disabled:opacity-25 disabled:cursor-not-allowed',
      danger
        ? 'border-phos-800 text-phos-600 hover:text-sev-critical hover:border-sev-critical/60'
        : 'border-phos-800 text-phos-500 hover:text-phos-glow hover:border-phos-500',
    ].join(' ')}
  >
    {children}
  </button>
);
