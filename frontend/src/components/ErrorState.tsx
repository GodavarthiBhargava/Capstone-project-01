import React from 'react';
import { AlertCircle, RefreshCw } from 'lucide-react';

interface ErrorStateProps {
  message?: string;
  onRetry: () => void;
}

export const ErrorState: React.FC<ErrorStateProps> = ({
  message = 'Unable to connect to security API or database.',
  onRetry,
}) => {
  return (
    <div className="rounded-xl border border-red-800/60 bg-red-950/30 p-8 text-center my-6 shadow-xl">
      <div className="inline-flex p-3 rounded-full bg-red-950/80 border border-red-800/80 text-red-400 mb-3">
        <AlertCircle className="w-8 h-8 animate-pulse" />
      </div>
      <h3 className="text-lg font-bold text-white mb-1">
        API Connection Alert
      </h3>
      <p className="text-sm text-red-300 max-w-md mx-auto mb-4">
        {message}
      </p>
      <button
        onClick={onRetry}
        className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 active:bg-red-700 text-white font-semibold text-xs transition-colors shadow-lg shadow-red-900/40"
      >
        <RefreshCw className="w-4 h-4" />
        <span>Retry Connection</span>
      </button>
    </div>
  );
};
