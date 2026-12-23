import React, { useEffect, useState } from 'react';

const BOOT_LINES = [
  'initialising secure channel ..........',
  'authenticating to findings store .....',
  'loading random-forest risk model .....',
  'computing priority distribution ......',
  'rendering tactical overlay ...........',
];

export const LoadingState: React.FC = () => {
  const [step, setStep] = useState(0);

  useEffect(() => {
    const id = window.setInterval(
      () => setStep((s) => Math.min(s + 1, BOOT_LINES.length)),
      280
    );
    return () => window.clearInterval(id);
  }, []);

  return (
    <div className="hud p-6">
      <span className="hud-corners" aria-hidden="true" />
      <p className="text-[13.5px] font-bold uppercase tracking-[0.12em] text-phos-glow glow mb-3">
        ::: establishing link
      </p>
      <div className="space-y-1 font-mono text-[13.5px]">
        {BOOT_LINES.map((line, i) => (
          <div key={line} className="flex items-center gap-2">
            <span className="text-phos-500">&gt;</span>
            <span className={i < step ? 'text-phos-400' : 'text-phos-600'}>{line}</span>
            {i < step ? (
              <span className="text-phos-glow font-bold">[ OK ]</span>
            ) : i === step ? (
              <span className="text-phos-500 animate-pulse">[ ... ]</span>
            ) : null}
          </div>
        ))}
      </div>
      <div className="meter mt-4">
        <span
          className="meter-seg transition-all duration-300"
          style={{ width: `${(step / BOOT_LINES.length) * 100}%` }}
        />
      </div>
    </div>
  );
};
