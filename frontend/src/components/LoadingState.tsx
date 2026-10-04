import React from 'react';
import { ShieldAlert } from 'lucide-react';

export const LoadingState: React.FC = () => {
  return (
    <div className="rounded-xl border border-surface-border bg-surface-card/60 p-12 text-center my-6 shadow-xl">
      <div className="inline-flex p-3 rounded-full bg-cyber-blue/10 border border-cyber-blue/20 text-cyber-blue mb-4">
        <ShieldAlert className="w-8 h-8 animate-bounce" />
      </div>
      <h3 className="text-base font-bold text-white mb-1">
        Loading Security Posture Findings...
      </h3>
      <p className="text-xs text-slate-400">
        Querying PostgreSQL database and computing live risk metrics.
      </p>
    </div>
  );
};
