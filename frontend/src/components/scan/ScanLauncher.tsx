import React, { useMemo, useState } from 'react';
import {
  GitBranch,
  Loader2,
  Play,
  ShieldCheck,
  AlertTriangle,
  Container,
  Settings2,
  Github,
} from 'lucide-react';
import { SCANNER_KEYS, ScannerKey, ToolingStatus } from '../../types/scan';
import { Panel } from '../ui/Hud';

interface ScanLauncherProps {
  tooling: ToolingStatus | null;
  busy: boolean;
  error: string | null;
  onStart: (repoUrl: string, branch: string, scanners: ScannerKey[]) => void;
}

const SCANNER_META: Record<ScannerKey, { title: string; detail: string }> = {
  semgrep: { title: 'SEMGREP', detail: 'SAST · insecure code patterns' },
  'npm-audit': { title: 'NPM-AUDIT', detail: 'SCA · vulnerable dependencies' },
  trivy: { title: 'TRIVY', detail: 'deps · IaC · misconfiguration' },
  trufflehog: { title: 'TRUFFLEHOG', detail: 'secrets · keys · tokens' },
};

const EXAMPLES = [
  'https://github.com/OWASP/NodeGoat',
  'https://github.com/appsecco/dvna',
  'https://github.com/digininja/DVWA',
];

export const ScanLauncher: React.FC<ScanLauncherProps> = ({
  tooling,
  busy,
  error,
  onStart,
}) => {
  const [repoUrl, setRepoUrl] = useState('');
  const [branch, setBranch] = useState('');
  const [selected, setSelected] = useState<ScannerKey[]>([...SCANNER_KEYS]);
  const [showAdvanced, setShowAdvanced] = useState(false);

  const unavailable = useMemo(
    () =>
      tooling
        ? SCANNER_KEYS.filter((k) => tooling.scanners[k] && !tooling.scanners[k].available)
        : [],
    [tooling]
  );

  const toggleScanner = (key: ScannerKey) =>
    setSelected((prev) => (prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]));

  const canSubmit = repoUrl.trim().length > 3 && selected.length > 0 && !busy;

  const handleSubmit = (event: React.FormEvent) => {
    event.preventDefault();
    if (canSubmit) onStart(repoUrl.trim(), branch.trim(), selected);
  };

  return (
    <Panel
      title="Target Acquisition"
      icon={Github}
      meta={
        <span className="text-[12px] uppercase tracking-wider text-phos-600">
          git · https only
        </span>
      }
      bodyClassName="p-4"
    >
      <p className="text-[13.5px] text-phos-500 leading-relaxed mb-3">
        <span className="text-phos-glow">&gt;</span> Supply a repository URL. The platform clones it,
        executes every available engine, normalizes and deduplicates the output, scores each finding
        with the AI risk model and publishes the result.
        <span className="text-phos-500"> No manual commands.</span>
      </p>

      <form onSubmit={handleSubmit} className="space-y-3">
        {/* ------------------------------------------------------- URL input */}
        <div>
          <label
            htmlFor="repo-url"
            className="block text-[12px] font-bold uppercase tracking-[0.11em] text-phos-600 mb-1.5"
          >
            Repository URL
          </label>
          <div className="flex flex-col sm:flex-row gap-2">
            <div className="relative flex-1">
              <span className="absolute left-2.5 top-1/2 -translate-y-1/2 text-phos-glow text-[14.5px] font-bold pointer-events-none">
                $
              </span>
              <input
                id="repo-url"
                type="text"
                value={repoUrl}
                onChange={(e) => setRepoUrl(e.target.value)}
                placeholder="https://github.com/organisation/project"
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
                className="w-full pl-7 pr-3 py-2 bg-[#04110b] border border-phos-600 text-[14.5px] text-phos-200 placeholder:text-phos-600 focus:outline-none focus:border-phos-glow focus:shadow-phos transition-all disabled:opacity-50"
              />
            </div>
            <button
              type="submit"
              disabled={!canSubmit}
              className="flex items-center justify-center gap-2 px-5 py-2 border-2 border-phos-glow bg-phos-glow/10 text-[13.5px] font-bold uppercase tracking-[0.1em] text-phos-glow hover:bg-phos-glow/20 hover:shadow-phos-lg transition-all disabled:opacity-30 disabled:cursor-not-allowed disabled:border-phos-700 disabled:text-phos-500 whitespace-nowrap"
            >
              {busy ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  initialising
                </>
              ) : (
                <>
                  <Play className="w-3.5 h-3.5" />
                  clone &amp; start scanning
                </>
              )}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 mt-2">
            <span className="text-[12px] uppercase tracking-wider text-phos-500">presets:</span>
            {EXAMPLES.map((example) => (
              <button
                key={example}
                type="button"
                disabled={busy}
                onClick={() => setRepoUrl(example)}
                className="text-[12px] px-1.5 py-0.5 border border-phos-700 text-phos-400 hover:text-phos-glow hover:border-phos-500 transition-colors disabled:opacity-40"
              >
                {example.replace('https://github.com/', '')}
              </button>
            ))}
          </div>
        </div>

        {/* ----------------------------------------------------------- error */}
        {error && (
          <div
            role="alert"
            className="flex items-start gap-2 px-4 py-2.5 border text-[13px]"
            style={{ borderColor: 'rgba(255,45,85,0.5)', background: 'rgba(255,45,85,0.07)', color: '#ffa8bb' }}
          >
            <AlertTriangle className="w-3.5 h-3.5 mt-0.5 shrink-0" style={{ color: '#ff4d6d' }} />
            <span>{error}</span>
          </div>
        )}

        {/* -------------------------------------------------------- advanced */}
        <button
          type="button"
          onClick={() => setShowAdvanced((v) => !v)}
          className="flex items-center gap-1.5 text-[12px] font-bold uppercase tracking-wider text-phos-600 hover:text-phos-glow transition-colors"
        >
          <Settings2 className="w-3 h-3" />
          {showAdvanced ? 'hide' : 'show'} scan options
        </button>

        {showAdvanced && (
          <div className="space-y-3 border-t border-phos-700/60 pt-3">
            <div className="max-w-xs">
              <label
                htmlFor="branch"
                className="block text-[12px] font-bold uppercase tracking-[0.11em] text-phos-600 mb-1.5"
              >
                Branch (optional)
              </label>
              <div className="relative">
                <GitBranch className="absolute left-2.5 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-phos-600" />
                <input
                  id="branch"
                  type="text"
                  value={branch}
                  onChange={(e) => setBranch(e.target.value)}
                  placeholder="default branch"
                  disabled={busy}
                  className="w-full pl-8 pr-3 py-1.5 bg-[#04110b] border border-phos-700 text-[13.5px] text-phos-200 placeholder:text-phos-600 focus:outline-none focus:border-phos-glow transition-colors disabled:opacity-50"
                />
              </div>
            </div>

            <div>
              <span className="block text-[12px] font-bold uppercase tracking-[0.11em] text-phos-600 mb-1.5">
                Engine Selection
              </span>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
                {SCANNER_KEYS.map((key) => {
                  const meta = SCANNER_META[key];
                  const info = tooling?.scanners?.[key];
                  const available = info ? info.available : true;
                  const active = selected.includes(key);
                  return (
                    <button
                      key={key}
                      type="button"
                      disabled={busy}
                      onClick={() => toggleScanner(key)}
                      aria-pressed={active}
                      className={[
                        'text-left px-2.5 py-2 border transition-all disabled:opacity-50',
                        active
                          ? 'border-phos-glow bg-phos-glow/10 shadow-phos'
                          : 'border-phos-800 bg-phos-900/40 hover:border-phos-600',
                      ].join(' ')}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={`text-[12.5px] font-bold tracking-wider ${
                            active ? 'text-phos-glow' : 'text-phos-500'
                          }`}
                        >
                          [{active ? 'X' : ' '}] {meta.title}
                        </span>
                        <span
                          className="text-[11px] font-bold px-1 border"
                          style={
                            available
                              ? { color: '#00ff95', borderColor: '#00ff9566' }
                              : { color: '#ffc247', borderColor: '#ffc24766' }
                          }
                        >
                          {info ? (available ? info.mode.toUpperCase() : 'N/A') : '···'}
                        </span>
                      </div>
                      <p className="text-[12px] text-phos-500 mt-0.5">{meta.detail}</p>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        )}

        {/* --------------------------------------------------- tooling state */}
        {tooling && (
          <div
            className="flex items-start gap-2 px-4 py-2.5 border text-[12.5px] leading-relaxed"
            style={
              unavailable.length === 0
                ? { borderColor: 'rgba(0,255,136,0.35)', background: 'rgba(0,255,136,0.05)', color: '#a8f8d2' }
                : { borderColor: 'rgba(255,182,39,0.4)', background: 'rgba(255,182,39,0.05)', color: '#ffd98a' }
            }
          >
            {unavailable.length === 0 ? (
              <ShieldCheck className="w-3.5 h-3.5 mt-0.5 shrink-0" style={{ color: '#00ff95' }} />
            ) : (
              <Container className="w-3.5 h-3.5 mt-0.5 shrink-0" style={{ color: '#ffc247' }} />
            )}
            <div>
              {unavailable.length === 0 ? (
                <span>
                  <strong className="uppercase tracking-wider">full coverage online</strong> — all
                  four engines are executable on this host.
                </span>
              ) : (
                <>
                  <span>
                    <strong className="uppercase tracking-wider">partial coverage</strong> —{' '}
                    {unavailable.map((k) => SCANNER_META[k].title).join(', ')}{' '}
                    {unavailable.length === 1 ? 'is' : 'are'} not runnable.
                  </span>
                  {!tooling.docker_available && (
                    <span className="block mt-0.5 opacity-80">
                      Start Docker Desktop to enable them automatically. The scan still runs with the
                      remaining engines.
                    </span>
                  )}
                </>
              )}
            </div>
          </div>
        )}
      </form>
    </Panel>
  );
};
