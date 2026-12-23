import React from 'react';
import { ShieldAlert, RefreshCw } from 'lucide-react';

interface ErrorStateProps {
  message?: string;
  onRetry: () => void;
}

export const ErrorState: React.FC<ErrorStateProps> = ({
  message = 'Unable to reach the findings API.',
  onRetry,
}) => (
  <div
    className="hud p-6 text-center"
    style={{ borderColor: 'rgba(255,45,85,0.45)' }}
    role="alert"
  >
    <span
      className="hud-corners"
      aria-hidden="true"
      style={{ color: '#ff4d6d' }}
    />
    <ShieldAlert
      className="w-8 h-8 mx-auto animate-pulse"
      style={{ color: '#ff4d6d' }}
    />
    <p
      className="text-[14.5px] font-bold uppercase tracking-[0.12em] mt-3"
      style={{ color: '#ff4d6d' }}
    >
      :: link failure ::
    </p>
    <p className="text-[13.5px] text-phos-400 max-w-md mx-auto mt-2 leading-relaxed">
      {message}
    </p>
    <pre className="text-[12.5px] text-phos-500 mt-3">
      {'> expected backend at http://localhost:8000'}
    </pre>
    <button
      onClick={onRetry}
      className="inline-flex items-center gap-2 px-4 py-1.5 mt-4 border border-phos-500 text-[13px] font-bold uppercase tracking-[0.1em] text-phos-glow hover:bg-phos-glow/10 hover:shadow-phos transition-all"
    >
      <RefreshCw className="w-3.5 h-3.5" />
      retry connection
    </button>
  </div>
);
