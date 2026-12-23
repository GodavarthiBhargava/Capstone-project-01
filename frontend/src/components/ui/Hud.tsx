import React from 'react';

/* ==========================================================================
   Shared phosphor-terminal primitives.
   Every panel in the interface is composed from these so the HUD language
   stays consistent: corner brackets, uppercase title bars, dotted leaders,
   segmented meters.
   ========================================================================== */

interface PanelProps {
  title?: string;
  /** Right-aligned content in the title bar (counts, status, actions). */
  meta?: React.ReactNode;
  icon?: React.ElementType;
  className?: string;
  bodyClassName?: string;
  children: React.ReactNode;
}

export const Panel: React.FC<PanelProps> = ({
  title,
  meta,
  icon: Icon,
  className = '',
  bodyClassName = '',
  children,
}) => (
  <section className={`hud ${className}`}>
    <span className="hud-corners" aria-hidden="true" />
    {title && (
      <header className="hud-title">
        {Icon && <Icon className="w-3.5 h-3.5" />}
        <span className="glow-soft">{title}</span>
        {meta && <span className="ml-auto font-normal tracking-normal normal-case">{meta}</span>}
      </header>
    )}
    <div className={bodyClassName}>{children}</div>
  </section>
);

/** Label ......... value row, as used throughout the reference HUD. */
export const Readout: React.FC<{
  label: string;
  value: React.ReactNode;
  valueClass?: string;
}> = ({ label, value, valueClass = 'text-phos-300' }) => (
  <div className="flex items-baseline text-[13.5px]">
    <span className="uppercase tracking-wider text-phos-600">{label}</span>
    <span className="leader" aria-hidden="true" />
    <span className={`font-bold ${valueClass}`}>{value}</span>
  </div>
);

/** Horizontal bar meter with optional segmentation and colour override. */
export const Meter: React.FC<{
  value: number;
  max?: number;
  color?: string;
  segmented?: boolean;
  className?: string;
}> = ({ value, max = 100, color, segmented = true, className = '' }) => {
  const pct = max > 0 ? Math.max(0, Math.min(100, (value / max) * 100)) : 0;
  return (
    <div className={`meter ${className}`}>
      <span
        className={segmented ? 'meter-seg' : ''}
        style={{
          width: `${pct}%`,
          ...(color
            ? { background: color, boxShadow: `0 0 10px ${color}aa` }
            : {}),
        }}
      />
    </div>
  );
};

/** Uppercase section eyebrow with a trailing rule. */
export const SectionLabel: React.FC<{ children: React.ReactNode; className?: string }> = ({
  children,
  className = '',
}) => (
  <div className={`flex items-center gap-3 ${className}`}>
    <span className="text-[12.5px] font-bold uppercase tracking-[0.13em] text-phos-500 glow-soft">
      {children}
    </span>
    <span className="flex-1 h-px bg-phos-700/60" />
  </div>
);

/** Small status pill. */
export const Tag: React.FC<{
  children: React.ReactNode;
  color?: string;
  className?: string;
}> = ({ children, color, className = '' }) => (
  <span
    className={`inline-flex items-center gap-1 px-1.5 py-0.5 text-[12px] font-bold uppercase tracking-wider border ${className}`}
    style={
      color
        ? { color, borderColor: `${color}66`, background: `${color}14` }
        : undefined
    }
  >
    {children}
  </span>
);

/** Blinking connection dot. */
export const Pulse: React.FC<{ ok?: boolean; className?: string }> = ({
  ok = true,
  className = '',
}) => (
  <span className={`relative flex h-1.5 w-1.5 ${className}`}>
    <span
      className="absolute inline-flex h-full w-full animate-ping opacity-75"
      style={{ background: ok ? '#00ff95' : '#ff4d6d' }}
    />
    <span
      className="relative inline-flex h-1.5 w-1.5"
      style={{ background: ok ? '#00ff95' : '#ff4d6d' }}
    />
  </span>
);

/** Severity palette shared by every chart, table and card. */
export const SEV_COLORS: Record<string, string> = {
  CRITICAL: '#ff4d6d',
  HIGH: '#ffc247',
  MEDIUM: '#45d7ff',
  LOW: '#00ff95',
  INFO: '#58d79f',
  UNKNOWN: '#58d79f',
};

export const SCANNER_COLORS: Record<string, string> = {
  semgrep: '#00ff95',
  'npm-audit': '#2bf79a',
  trivy: '#3cb782',
  trufflehog: '#a8f8d2',
};

/** Deterministic pseudo-hex blocks, used as decorative HUD filler. */
export const hexBlock = (seed: number, length = 8): string => {
  let out = '';
  let x = seed * 2654435761;
  for (let i = 0; i < length; i += 1) {
    x = (x ^ (x << 13)) >>> 0;
    x = (x ^ (x >>> 17)) >>> 0;
    x = (x ^ (x << 5)) >>> 0;
    out += (x % 16).toString(16).toUpperCase();
  }
  return out;
};
