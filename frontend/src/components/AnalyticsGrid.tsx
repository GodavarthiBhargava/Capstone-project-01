import React from 'react';
import {
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
} from 'recharts';
import { Activity, Radar, Boxes } from 'lucide-react';
import { StatItem, SummaryResponse } from '../types/vulnerability';
import { Panel, Readout, Meter, SEV_COLORS, SCANNER_COLORS } from './ui/Hud';

interface AnalyticsGridProps {
  priorityStats: StatItem[];
  scannerStats: StatItem[];
  summary: SummaryResponse | null;
  /** Project the charts describe. */
  assetLabel?: string;
}

const HudTooltip = ({ active, payload, label }: any) => {
  if (!active || !payload?.length) return null;
  const point = payload[0];
  return (
    <div className="border border-phos-500/60 bg-[#0b2718] px-2.5 py-1.5 text-[12.5px] shadow-phos">
      <p className="uppercase tracking-wider text-phos-glow font-bold">
        {label || point.name}
      </p>
      <p className="text-phos-300 mt-0.5">
        COUNT: <span className="font-bold">{point.value}</span>
      </p>
    </div>
  );
};

export const AnalyticsGrid: React.FC<AnalyticsGridProps> = ({
  priorityStats,
  scannerStats,
  summary,
  assetLabel = 'ALL_TARGETS',
}) => {
  const priorityData = priorityStats.filter((s) => s.value > 0);
  const totalPriority = priorityStats.reduce((sum, s) => sum + s.value, 0);
  const maxScanner = Math.max(1, ...scannerStats.map((s) => s.value));

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
      {/* ------------------------------------------- priority distribution */}
      <Panel
        title="Priority Distribution"
        icon={Radar}
        meta={<span className="text-[12px] text-phos-600 font-mono">{assetLabel}</span>}
        bodyClassName="p-4"
      >
        <div className="h-[168px] relative">
          {totalPriority === 0 ? (
            <EmptyChart />
          ) : (
            <>
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={priorityData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={48}
                    outerRadius={72}
                    paddingAngle={3}
                    stroke="#04110b"
                    strokeWidth={2}
                  >
                    {priorityData.map((entry) => (
                      <Cell
                        key={entry.name}
                        fill={SEV_COLORS[entry.name.toUpperCase()] || SEV_COLORS.INFO}
                      />
                    ))}
                  </Pie>
                  <Tooltip content={<HudTooltip />} />
                </PieChart>
              </ResponsiveContainer>
              {/* Centre readout */}
              <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
                <span className="text-2xl font-bold text-phos-glow glow leading-none tabular-nums">
                  {totalPriority}
                </span>
                <span className="text-[11px] uppercase tracking-[0.12em] text-phos-600 mt-1">
                  Findings
                </span>
              </div>
            </>
          )}
        </div>

        <div className="space-y-1 mt-2">
          {priorityStats.map((stat) => {
            const color = SEV_COLORS[stat.name.toUpperCase()] || SEV_COLORS.INFO;
            return (
              <Readout
                key={stat.name}
                label={stat.name}
                value={
                  <span style={{ color }}>
                    {stat.value}
                    <span className="text-phos-500 ml-1.5 font-normal">
                      {stat.percentage?.toFixed(1)}%
                    </span>
                  </span>
                }
              />
            );
          })}
        </div>
      </Panel>

      {/* ------------------------------------------------ risk score buckets */}
      <Panel
        title="AI Risk Spectrum"
        icon={Activity}
        meta={
          summary ? (
            <span className="text-[12px] text-phos-600 font-mono">
              MEAN {summary.average_ai_risk_score.toFixed(2)}
            </span>
          ) : null
        }
        bodyClassName="p-4"
      >
        <RiskSpectrum summary={summary} priorityStats={priorityStats} />
      </Panel>

      {/* --------------------------------------------------- scanner coverage */}
      <Panel
        title="Scanner Coverage"
        icon={Boxes}
        meta={
          <span className="text-[12px] text-phos-600 font-mono">
            {scannerStats.length} ENGINES
          </span>
        }
        bodyClassName="p-4"
      >
        <div className="h-[168px]">
          {scannerStats.length === 0 ? (
            <EmptyChart />
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={scannerStats}
                layout="vertical"
                margin={{ top: 4, right: 12, left: 8, bottom: 4 }}
              >
                <CartesianGrid horizontal={false} stroke="rgba(0,255,136,0.1)" />
                <XAxis type="number" axisLine={false} tickLine={false} />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={66}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip content={<HudTooltip />} cursor={{ fill: 'rgba(0,255,136,0.07)' }} />
                <Bar dataKey="value" barSize={14}>
                  {scannerStats.map((entry) => (
                    <Cell
                      key={entry.name}
                      fill={SCANNER_COLORS[entry.name] || '#58d79f'}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>

        <div className="space-y-1.5 mt-2">
          {scannerStats.map((stat) => (
            <div key={stat.name}>
              <div className="flex items-baseline justify-between text-[12.5px]">
                <span className="uppercase tracking-wider text-phos-500">{stat.name}</span>
                <span className="font-bold text-phos-200">
                  {stat.value}
                  <span className="text-phos-500 ml-1.5 font-normal">
                    {stat.percentage?.toFixed(1)}%
                  </span>
                </span>
              </div>
              <Meter
                value={stat.value}
                max={maxScanner}
                color={SCANNER_COLORS[stat.name] || '#58d79f'}
                className="mt-0.5 !h-1.5"
              />
            </div>
          ))}
        </div>
      </Panel>
    </div>
  );
};

/** Histogram of findings across AI risk score bands. */
const RiskSpectrum: React.FC<{
  summary: SummaryResponse | null;
  priorityStats: StatItem[];
}> = ({ summary, priorityStats }) => {
  const get = (name: string) =>
    priorityStats.find((s) => s.name.toUpperCase() === name)?.value ?? 0;

  const buckets = [
    { band: '0-4', label: 'LOW', value: get('LOW'), color: SEV_COLORS.LOW },
    { band: '4-6', label: 'MEDIUM', value: get('MEDIUM'), color: SEV_COLORS.MEDIUM },
    { band: '6-8', label: 'HIGH', value: get('HIGH'), color: SEV_COLORS.HIGH },
    { band: '8-10', label: 'CRITICAL', value: get('CRITICAL'), color: SEV_COLORS.CRITICAL },
  ];

  const total = buckets.reduce((sum, b) => sum + b.value, 0);

  return (
    <>
      <div className="h-[168px]">
        {total === 0 ? (
          <EmptyChart />
        ) : (
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={buckets} margin={{ top: 8, right: 8, left: -14, bottom: 4 }}>
              <CartesianGrid vertical={false} stroke="rgba(0,255,136,0.1)" />
              <XAxis dataKey="band" axisLine={false} tickLine={false} />
              <YAxis axisLine={false} tickLine={false} />
              <Tooltip content={<HudTooltip />} cursor={{ fill: 'rgba(0,255,136,0.07)' }} />
              <Bar dataKey="value" barSize={26}>
                {buckets.map((b) => (
                  <Cell key={b.band} fill={b.color} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        )}
      </div>

      <div className="space-y-1 mt-2">
        <Readout
          label="Mean AI Risk"
          value={
            <span className="text-phos-glow">
              {(summary?.average_ai_risk_score ?? 0).toFixed(2)} / 10
            </span>
          }
        />
        <Readout
          label="Baseline CVSS"
          value={
            <span className="text-phos-300">
              {(summary?.average_cvss ?? 0).toFixed(2)} / 10
            </span>
          }
        />
        <Readout
          label="Delta"
          value={
            <span className="text-phos-400">
              {(
                (summary?.average_ai_risk_score ?? 0) - (summary?.average_cvss ?? 0)
              ).toFixed(2)}
            </span>
          }
        />
      </div>
    </>
  );
};

const EmptyChart: React.FC = () => (
  <div className="h-full flex flex-col items-center justify-center text-phos-500">
    <span className="text-[12.5px] uppercase tracking-[0.12em]">No signal</span>
    <span className="text-[11.5px] mt-1">awaiting scan data</span>
  </div>
);
