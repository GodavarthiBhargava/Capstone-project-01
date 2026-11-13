import React, { useEffect } from 'react';
import { X, ExternalLink, Crosshair, Gauge, FileCode } from 'lucide-react';
import { FindingResponse } from '../types/vulnerability';
import { Readout, Meter, SEV_COLORS, hexBlock } from './ui/Hud';

interface FindingDetailModalProps {
  finding: FindingResponse;
  onClose: () => void;
}

const FEATURES: Array<{ key: string; label: string; hint: string }> = [
  { key: 'severity_cvss', label: 'S · Severity (CVSS)', hint: 'Intrinsic technical severity' },
  { key: 'scanner_confidence', label: 'C · Scanner Confidence', hint: 'Detection reliability' },
  { key: 'asset_criticality', label: 'A · Asset Criticality', hint: 'Business importance' },
  { key: 'network_exposure', label: 'E · Network Exposure', hint: 'Reachability from untrusted networks' },
  { key: 'threat_intelligence', label: 'T · Threat Intelligence', hint: 'Known exploitation signal' },
];

export const FindingDetailModal: React.FC<FindingDetailModalProps> = ({ finding, onClose }) => {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    document.body.style.overflow = 'hidden';
    return () => {
      window.removeEventListener('keydown', onKey);
      document.body.style.overflow = '';
    };
  }, [onClose]);

  const color = SEV_COLORS[finding.priority] || SEV_COLORS.INFO;
  const features = finding.risk_features || {};

  return (
    <div
      className="fixed inset-0 z-[60] flex items-start justify-center p-4 overflow-y-auto bg-black/85 backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
    >
      <div
        className="hud relative w-full max-w-4xl my-6"
        onClick={(e) => e.stopPropagation()}
      >
        <span className="hud-corners" aria-hidden="true" />

        {/* Header */}
        <div className="flex items-start gap-3 px-4 py-3 border-b border-phos-700/70 bg-phos-glow/[0.04]">
          <Crosshair className="w-4 h-4 mt-0.5 shrink-0" style={{ color }} />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 flex-wrap">
              <h2 className="text-[13px] font-bold text-phos-glow glow tracking-wide">
                {finding.vulnerability_id || finding.finding_id}
              </h2>
              <span
                className="px-1.5 py-0.5 text-[9.5px] font-bold uppercase tracking-[0.14em] border"
                style={{ color, borderColor: `${color}66`, background: `${color}12` }}
              >
                {finding.priority}
              </span>
              <span className="px-1.5 py-0.5 text-[9.5px] uppercase tracking-wider border border-phos-700 text-phos-400">
                {finding.scanner}
              </span>
              <span className="px-1.5 py-0.5 text-[9.5px] uppercase tracking-wider border border-phos-700 text-phos-400">
                {finding.asset_name}
              </span>
            </div>
            <p className="text-[11.5px] text-phos-200 mt-1">{finding.title}</p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close"
            className="p-1 border border-phos-700 text-phos-500 hover:text-phos-glow hover:border-phos-glow transition-all shrink-0"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-5 gap-0">
          {/* ------------------------------------------------ left: scores */}
          <div className="lg:col-span-2 p-4 border-b lg:border-b-0 lg:border-r border-phos-700/70 space-y-4">
            <div className="text-center py-3 border border-phos-700/70 bg-phos-glow/[0.03]">
              <p className="text-[9.5px] uppercase tracking-[0.2em] text-phos-600">
                AI Risk Score
              </p>
              <p
                className="text-5xl font-bold leading-none mt-1.5 tabular-nums"
                style={{ color, textShadow: `0 0 20px ${color}66` }}
              >
                {finding.ai_risk_score.toFixed(2)}
              </p>
              <p className="text-[9.5px] text-phos-600 mt-1">/ 10.00</p>
              <Meter
                value={finding.ai_risk_score}
                max={10}
                color={color}
                className="mx-6 mt-3"
              />
            </div>

            <div className="space-y-1.5">
              <p className="text-[9.5px] font-bold uppercase tracking-[0.18em] text-phos-500 flex items-center gap-1.5">
                <Gauge className="w-3 h-3" />
                Model Feature Vector
              </p>
              {FEATURES.map((feature) => {
                const raw = (features as Record<string, number | undefined>)[feature.key];
                const value = typeof raw === 'number' ? raw : 0;
                const normalised = feature.key === 'severity_cvss' ? value / 10 : value;
                return (
                  <div key={feature.key} title={feature.hint}>
                    <div className="flex items-baseline justify-between text-[10px]">
                      <span className="text-phos-500">{feature.label}</span>
                      <span className="font-bold text-phos-200 tabular-nums">
                        {value.toFixed(2)}
                      </span>
                    </div>
                    <Meter value={normalised * 100} className="mt-0.5 !h-1.5" />
                  </div>
                );
              })}
            </div>

            <div className="space-y-1 pt-2 border-t border-phos-700/50">
              <Readout label="CVSS Baseline" value={finding.cvss?.toFixed(1) ?? 'n/a'} />
              <Readout label="Severity" value={finding.severity} />
              <Readout label="Status" value={finding.status.toUpperCase()} />
              <Readout label="Type" value={finding.finding_type} />
              <Readout
                label="Trace"
                value={<span className="font-mono text-phos-600">{hexBlock(finding.id, 8)}</span>}
              />
            </div>
          </div>

          {/* ------------------------------------------- right: description */}
          <div className="lg:col-span-3 p-4 space-y-4">
            <section>
              <p className="text-[9.5px] font-bold uppercase tracking-[0.18em] text-phos-500 mb-1.5">
                Description
              </p>
              <p className="text-[11.5px] text-phos-300 leading-relaxed whitespace-pre-wrap max-h-44 overflow-y-auto pr-1">
                {finding.description || 'No description supplied by the scanner.'}
              </p>
            </section>

            <section className="grid grid-cols-2 gap-x-4 gap-y-1">
              <Readout label="Finding ID" value={
                <span className="font-mono text-[10px]">{finding.finding_id}</span>
              } />
              <Readout label="Project" value={finding.asset_name || '—'} />
              <Readout label="Package" value={finding.package_name || '—'} />
              <Readout label="Version" value={finding.package_version || '—'} />
              <Readout label="Ecosystem" value={finding.package_ecosystem || '—'} />
              <Readout
                label="CWE"
                value={finding.cwe?.length ? finding.cwe.join(', ') : '—'}
              />
            </section>

            {finding.file_path && (
              <section>
                <p className="text-[9.5px] font-bold uppercase tracking-[0.18em] text-phos-500 mb-1.5 flex items-center gap-1.5">
                  <FileCode className="w-3 h-3" />
                  Location
                </p>
                <code className="block px-2.5 py-1.5 border border-phos-700 bg-[#000503] text-[10.5px] text-phos-300 break-all">
                  {finding.file_path}
                  {finding.line_number ? `:${finding.line_number}` : ''}
                </code>
              </section>
            )}

            {finding.references && finding.references.length > 0 && (
              <section>
                <p className="text-[9.5px] font-bold uppercase tracking-[0.18em] text-phos-500 mb-1.5">
                  References ({finding.references.length})
                </p>
                <ul className="space-y-1 max-h-36 overflow-y-auto pr-1">
                  {finding.references.slice(0, 20).map((ref) => (
                    <li key={ref}>
                      <a
                        href={ref}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="flex items-start gap-1.5 text-[10.5px] text-phos-500 hover:text-phos-glow transition-colors break-all"
                      >
                        <ExternalLink className="w-3 h-3 mt-0.5 shrink-0" />
                        {ref}
                      </a>
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </div>
        </div>

        <div className="px-4 py-2 border-t border-phos-700/70 text-[9.5px] uppercase tracking-wider text-phos-700">
          press <span className="text-phos-400">ESC</span> or click outside to close
        </div>
      </div>
    </div>
  );
};
