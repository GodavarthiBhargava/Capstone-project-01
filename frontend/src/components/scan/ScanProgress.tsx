import React, { useEffect, useRef } from 'react';
import {
  CheckCircle2,
  XCircle,
  Loader2,
  Circle,
  MinusCircle,
  GitCommitHorizontal,
  Clock,
  LayoutGrid,
  RotateCw,
  Activity,
} from 'lucide-react';
import {
  PIPELINE_STAGES,
  SCANNER_KEYS,
  STAGE_ORDER,
  ScanJob,
  ScannerStatus,
} from '../../types/scan';
import { Panel, Meter, SEV_COLORS } from '../ui/Hud';

interface ScanProgressProps {
  job: ScanJob;
  onViewDashboard: (asset: string) => void;
  onRescan: () => void;
  rescanBusy: boolean;
}

const stageIndex = (status: string): number => {
  const idx = STAGE_ORDER.indexOf(status as any);
  return idx === -1 ? 0 : idx;
};

const STATE_LABEL: Record<string, string> = {
  pending: 'QUEUED',
  running: 'RUNNING',
  completed: 'COMPLETE',
  skipped: 'N/A',
  unavailable: 'OFFLINE',
  failed: 'FAILED',
  disabled: 'DISABLED',
};

const STATE_COLOR: Record<string, string> = {
  pending: '#1f6244',
  running: '#00ff95',
  completed: '#00ff95',
  skipped: '#58d79f',
  unavailable: '#ffc247',
  failed: '#ff4d6d',
  disabled: '#1f6244',
};

const ScannerIcon: React.FC<{ status: string }> = ({ status }) => {
  const cls = 'w-3.5 h-3.5';
  switch (status) {
    case 'running':
      return <Loader2 className={`${cls} animate-spin`} style={{ color: '#00ff95' }} />;
    case 'completed':
      return <CheckCircle2 className={cls} style={{ color: '#00ff95' }} />;
    case 'failed':
      return <XCircle className={cls} style={{ color: '#ff4d6d' }} />;
    case 'unavailable':
    case 'skipped':
    case 'disabled':
      return <MinusCircle className={cls} style={{ color: '#58d79f' }} />;
    default:
      return <Circle className={cls} style={{ color: '#1f6244' }} />;
  }
};

const LOG_COLORS: Record<string, string> = {
  info: 'text-phos-500',
  success: 'text-phos-glow',
  warning: 'text-sev-high',
  error: 'text-sev-critical',
};

const LOG_PREFIX: Record<string, string> = {
  info: '[*]',
  success: '[+]',
  warning: '[!]',
  error: '[x]',
};

const formatClock = (iso: string): string => {
  try {
    return new Date(iso).toISOString().slice(11, 19);
  } catch {
    return '--:--:--';
  }
};

const elapsed = (job: ScanJob): string => {
  const start = job.started_at || job.created_at;
  if (!start) return '—';
  const startMs = new Date(start.endsWith('Z') || start.includes('+') ? start : `${start}Z`).getTime();
  const endMs = job.finished_at
    ? new Date(job.finished_at.endsWith('Z') || job.finished_at.includes('+') ? job.finished_at : `${job.finished_at}Z`).getTime()
    : Date.now();
  const seconds = Math.max(0, Math.round((endMs - startMs) / 1000));
  const minutes = Math.floor(seconds / 60);
  return minutes > 0 ? `${minutes}m${String(seconds % 60).padStart(2, '0')}s` : `${seconds}s`;
};

export const ScanProgress: React.FC<ScanProgressProps> = ({
  job,
  onViewDashboard,
  onRescan,
  rescanBusy,
}) => {
  const logRef = useRef<HTMLDivElement | null>(null);
  const failed = job.status === 'failed';
  const done = job.status === 'completed';
  const current = stageIndex(job.status);

  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [job.logs?.length]);

  const headColor = done ? '#00ff95' : failed ? '#ff4d6d' : '#00ff95';

  return (
    <Panel
      title={`Pipeline :: ${job.repo_name}`}
      icon={Activity}
      meta={
        <span className="flex items-center gap-2 text-[12px] uppercase tracking-wider">
          {job.branch && (
            <span className="flex items-center gap-1 text-phos-600">
              <GitCommitHorizontal className="w-3 h-3" />
              {job.branch}
              {job.commit_sha ? `@${job.commit_sha.slice(0, 7)}` : ''}
            </span>
          )}
          <span className="flex items-center gap-1 text-phos-600">
            <Clock className="w-3 h-3" />
            {elapsed(job)}
          </span>
          <span
            className="font-bold px-1.5 py-0.5 border"
            style={{ color: headColor, borderColor: `${headColor}66`, background: `${headColor}12` }}
          >
            {job.status}
          </span>
        </span>
      }
    >
      {/* -------------------------------------------------------- url + bar */}
      <div className="px-4 pt-4">
        <p className="text-[12.5px] text-phos-500 truncate">{job.repo_url}</p>

        <div className="flex items-center justify-between mt-2 mb-1">
          <span className="text-[13.5px] font-bold uppercase tracking-[0.09em] text-phos-300">
            {job.stage}
            {!done && !failed && <span className="caret" />}
          </span>
          <span className="text-[14.5px] font-bold tabular-nums" style={{ color: headColor }}>
            {String(job.progress).padStart(3, '0')}%
          </span>
        </div>

        <Meter value={job.progress} color={headColor} className="!h-2.5" />
      </div>

      {/* ----------------------------------------------------------- stages */}
      <div className="px-4 py-3.5">
        <ol className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2">
          {PIPELINE_STAGES.map((stage) => {
            const idx = stageIndex(stage.key);
            const isDone = done || current > idx;
            const isActive = !done && !failed && current === idx;
            const isFailedHere = failed && current === idx;
            const color = isFailedHere ? '#ff4d6d' : isDone || isActive ? '#00ff95' : '#1f6244';

            return (
              <li
                key={stage.key}
                className="border px-2.5 py-2 transition-all"
                style={{
                  borderColor: `${color}66`,
                  background: isActive || isDone || isFailedHere ? `${color}0d` : 'transparent',
                }}
              >
                <div className="flex items-center gap-1.5">
                  {isFailedHere ? (
                    <XCircle className="w-3.5 h-3.5 shrink-0" style={{ color }} />
                  ) : isDone ? (
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" style={{ color }} />
                  ) : isActive ? (
                    <Loader2 className="w-3.5 h-3.5 shrink-0 animate-spin" style={{ color }} />
                  ) : (
                    <Circle className="w-3.5 h-3.5 shrink-0" style={{ color }} />
                  )}
                  <span
                    className="text-[12.5px] font-bold uppercase tracking-[0.09em]"
                    style={{ color: isDone || isActive || isFailedHere ? color : '#58d79f' }}
                  >
                    {stage.label}
                  </span>
                </div>
                <p className="text-[11.5px] text-phos-500 mt-1 leading-snug">{stage.description}</p>
              </li>
            );
          })}
        </ol>
      </div>

      {/* ---------------------------------------------------------- engines */}
      <div className="px-4 pb-4">
        <p className="text-[12px] font-bold uppercase tracking-[0.11em] text-phos-600 mb-1.5">
          Engine Execution
        </p>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
          {SCANNER_KEYS.map((key) => {
            const scanner: ScannerStatus | undefined = job.scanners?.[key];
            const state = scanner?.status || 'pending';
            const color = STATE_COLOR[state] || '#1f6244';

            return (
              <div
                key={key}
                className="border px-2.5 py-2 bg-phos-900/40"
                style={{ borderColor: `${color}55` }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[12.5px] font-bold tracking-wider text-phos-300 truncate">
                    {(scanner?.label || key).toUpperCase()}
                  </span>
                  <ScannerIcon status={state} />
                </div>

                <div className="flex items-center gap-1.5 mt-1">
                  <span className="text-[12px] font-bold" style={{ color }}>
                    {STATE_LABEL[state] || state.toUpperCase()}
                  </span>
                  {scanner?.mode && scanner.mode !== 'none' && (
                    <span className="text-[11px] px-1 border border-phos-800 text-phos-600">
                      {scanner.mode}
                    </span>
                  )}
                  {state === 'completed' && (
                    <span className="ml-auto text-[11px] text-phos-500 tabular-nums">
                      {scanner?.duration?.toFixed(1)}s
                    </span>
                  )}
                </div>

                {state === 'completed' ? (
                  <p className="text-[22px] font-bold text-phos-glow mt-1 leading-none tabular-nums">
                    {scanner?.findings ?? 0}
                    <span className="text-[11px] font-normal text-phos-500 ml-1.5 uppercase">
                      raw
                    </span>
                  </p>
                ) : (
                  scanner?.message && (
                    <p className="text-[11.5px] text-phos-500 mt-1 leading-snug line-clamp-3">
                      {scanner.message}
                    </p>
                  )
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* --------------------------------------------------------- rollup */}
      {done && (
        <div className="px-4 pb-4">
          <div
            className="border px-4 py-3.5"
            style={{ borderColor: 'rgba(0,255,136,0.4)', background: 'rgba(0,255,136,0.04)' }}
          >
            <p className="text-[12px] font-bold uppercase tracking-[0.11em] text-phos-600 mb-2">
              Result :: {job.repo_name}
            </p>
            <div className="flex flex-col xl:flex-row xl:items-end gap-3">
              <div className="grid grid-cols-3 sm:grid-cols-6 gap-3 flex-1">
                {(
                  [
                    ['FINDINGS', job.total_findings, '#00ff95'],
                    ['CRITICAL', job.critical_count, SEV_COLORS.CRITICAL],
                    ['HIGH', job.high_count, SEV_COLORS.HIGH],
                    ['MEDIUM', job.medium_count, SEV_COLORS.MEDIUM],
                    ['LOW', job.low_count, SEV_COLORS.LOW],
                    ['AVG RISK', job.average_risk_score.toFixed(2), '#2bf79a'],
                  ] as Array<[string, number | string, string]>
                ).map(([label, value, color]) => (
                  <div key={label}>
                    <p
                      className="text-xl font-bold leading-none tabular-nums"
                      style={{ color, textShadow: `0 0 10px ${color}55` }}
                    >
                      {value}
                    </p>
                    <p className="text-[11px] uppercase tracking-[0.09em] text-phos-500 mt-1">
                      {label}
                    </p>
                  </div>
                ))}
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <button
                  onClick={onRescan}
                  disabled={rescanBusy}
                  className="flex items-center gap-1.5 px-4 py-2 border border-phos-700 text-[12.5px] font-bold uppercase tracking-wider text-phos-400 hover:text-phos-glow hover:border-phos-500 transition-all disabled:opacity-40"
                >
                  <RotateCw className={`w-3 h-3 ${rescanBusy ? 'animate-spin' : ''}`} />
                  re-scan
                </button>
                <button
                  onClick={() => onViewDashboard(job.repo_name)}
                  className="flex items-center gap-1.5 px-4 py-1.5 border-2 border-phos-glow bg-phos-glow/10 text-[12.5px] font-bold uppercase tracking-[0.09em] text-phos-glow hover:bg-phos-glow/20 hover:shadow-phos-lg transition-all"
                >
                  <LayoutGrid className="w-3 h-3" />
                  open risk dashboard
                </button>
              </div>
            </div>

            {job.duplicates_merged > 0 && (
              <p className="text-[12px] text-phos-600 mt-2">
                {job.duplicates_merged} duplicate finding
                {job.duplicates_merged === 1 ? '' : 's'} merged across engines during normalization.
              </p>
            )}
          </div>
        </div>
      )}

      {/* --------------------------------------------------------- failure */}
      {failed && job.error && (
        <div className="px-4 pb-4">
          <div
            className="flex items-start gap-2 border px-4 py-2.5"
            style={{ borderColor: 'rgba(255,45,85,0.5)', background: 'rgba(255,45,85,0.06)' }}
          >
            <XCircle className="w-3.5 h-3.5 mt-0.5 shrink-0" style={{ color: '#ff4d6d' }} />
            <div>
              <p className="text-[12.5px] font-bold uppercase tracking-wider" style={{ color: '#ff4d6d' }}>
                pipeline aborted
              </p>
              <p className="text-[13px] mt-0.5 break-words" style={{ color: '#ffa8bb' }}>
                {job.error}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* ----------------------------------------------------- live console */}
      <div className="border-t border-phos-700/70">
        <div className="px-4 py-2 flex items-center justify-between">
          <span className="text-[12px] font-bold uppercase tracking-[0.11em] text-phos-600">
            stdout
          </span>
          <span className="text-[11.5px] text-phos-500 tabular-nums">
            {job.logs?.length || 0} lines
          </span>
        </div>
        <div
          ref={logRef}
          className="max-h-56 overflow-y-auto bg-[#04110b] border-t border-phos-800 px-4 py-2.5 text-[13px] leading-[1.6]"
        >
          {(job.logs || []).map((entry, index) => (
            <div key={index} className="flex gap-2">
              <span className="text-phos-600 shrink-0 tabular-nums">{formatClock(entry.ts)}</span>
              <span className={`${LOG_COLORS[entry.level] || 'text-phos-500'} shrink-0`}>
                {LOG_PREFIX[entry.level] || '[*]'}
              </span>
              <span className={LOG_COLORS[entry.level] || 'text-phos-500'}>{entry.message}</span>
            </div>
          ))}
          {(!job.logs || job.logs.length === 0) && (
            <span className="text-phos-600">waiting for worker<span className="caret" /></span>
          )}
        </div>
      </div>
    </Panel>
  );
};
