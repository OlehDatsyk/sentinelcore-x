import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { formatDay, formatDayHour, formatFull, formatNumber, formatShortTime, SEVERITIES, SEVERITY_COLOR, SEVERITY_LABEL, SEVERITY_SHORT } from "../lib/format";
import type { Severity, TimePoint } from "../lib/types";

const AXIS = { fontSize: 11, fill: "#7c8ba1" };
// Stacked from least to most severe, so the most urgent activity sits on top of each bar.
const STACK: Severity[] = ["info", "low", "medium", "high", "critical"];

function tickFormatter(stepSeconds: number) {
  return (value: number) => {
    const ms = value * 1000;
    if (stepSeconds <= 900) return formatShortTime(ms);
    if (stepSeconds <= 3600) return formatShortTime(ms);
    if (stepSeconds <= 21600) return formatDayHour(ms);
    return formatDay(ms);
  };
}

interface TooltipPayload { dataKey?: string | number; value?: number; color?: string; name?: string }

function SeverityTooltip({ active, payload, label }: { active?: boolean; payload?: TooltipPayload[]; label?: number }) {
  if (!active || !payload?.length || label === undefined) return null;
  const rows = [...payload].reverse();
  const total = rows.reduce((sum, row) => sum + (row.value ?? 0), 0);
  return (
    <div className="rounded-md border border-line bg-raised px-2.5 py-2 text-xs shadow-xl">
      <p className="mb-1 text-ink-2">{formatFull(label * 1000)}</p>
      <p className="tabular mb-1 font-semibold">{formatNumber(total)} events</p>
      {rows.map((row) => (
        <p key={row.dataKey} className="flex items-center justify-between gap-5">
          <span className="flex items-center gap-1.5 text-ink-2"><span className="inline-block h-0.5 w-2.5" style={{ backgroundColor: row.color }} />{SEVERITY_SHORT[String(row.dataKey)]}</span>
          <span className="tabular font-medium text-ink">{formatNumber(row.value ?? 0)}</span>
        </p>
      ))}
    </div>
  );
}

export function SeverityLegend() {
  return (
    <ul className="flex flex-wrap gap-x-3 gap-y-1">
      {SEVERITIES.map((severity) => (
        <li key={severity} className="flex items-center gap-1.5 text-xs text-ink-2">
          <span className="size-2 rounded-[2px]" style={{ backgroundColor: SEVERITY_COLOR[severity] }} aria-hidden />{SEVERITY_SHORT[severity]}
        </li>
      ))}
    </ul>
  );
}

export function ActivityChart({ points, stepSeconds, height = 260 }: { points: TimePoint[]; stepSeconds: number; height?: number }) {
  return (
    <div style={{ height }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={points} margin={{ top: 6, right: 4, bottom: 0, left: -12 }} barCategoryGap="16%">
          <CartesianGrid vertical={false} stroke="#1a2738" />
          <XAxis dataKey="ts" tickFormatter={tickFormatter(stepSeconds)} tick={AXIS} tickLine={false} axisLine={{ stroke: "#233249" }} minTickGap={36} />
          <YAxis tick={AXIS} tickLine={false} axisLine={false} allowDecimals={false} width={44} />
          <Tooltip content={<SeverityTooltip />} cursor={{ fill: "rgb(148 163 184 / 0.07)" }} isAnimationActive={false} />
          {STACK.map((severity) => (
            <Bar key={severity} dataKey={severity} stackId="events" fill={SEVERITY_COLOR[severity]} stroke="#111b2b" strokeWidth={1} isAnimationActive={false} maxBarSize={32} />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

/** Horizontal bars: compared by length and directly labelled, so they stay exact where a donut would not. */
export function SeverityBars({ counts }: { counts: Record<string, number> }) {
  const total = SEVERITIES.reduce((sum, severity) => sum + (counts[severity] ?? 0), 0);
  const max = Math.max(1, ...SEVERITIES.map((severity) => counts[severity] ?? 0));
  return (
    <ul className="space-y-2.5" aria-label="Events by severity">
      {SEVERITIES.map((severity) => {
        const value = counts[severity] ?? 0;
        return (
          <li key={severity}>
            <div className="mb-1 flex items-baseline justify-between text-xs">
              <span className="text-ink-2">{SEVERITY_LABEL[severity]}</span>
              <span className="tabular"><span className="font-semibold text-ink">{formatNumber(value)}</span> <span className="text-ink-3">{total ? `${Math.round((100 * value) / total)}%` : "0%"}</span></span>
            </div>
            <div className="h-1.5 rounded-full bg-raised"><div className="h-full rounded-full" style={{ width: value ? `${Math.max(1.5, (100 * value) / max)}%` : 0, backgroundColor: SEVERITY_COLOR[severity] }} /></div>
          </li>
        );
      })}
    </ul>
  );
}

export function TimelineChart({ points, height = 200 }: { points: { ts: number; step: number; total: number; suspicious: number; auth_failures: number }[]; height?: number }) {
  const step = points[0]?.step ?? 3600;
  const data = points.map((point) => ({ ts: point.ts, flagged: point.suspicious, other: Math.max(0, point.total - point.suspicious), auth_failures: point.auth_failures }));
  return (
    <div style={{ height }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 6, right: 4, bottom: 0, left: -12 }} barCategoryGap="14%">
          <CartesianGrid vertical={false} stroke="#1a2738" />
          <XAxis dataKey="ts" tickFormatter={tickFormatter(step)} tick={AXIS} tickLine={false} axisLine={{ stroke: "#233249" }} minTickGap={36} />
          <YAxis tick={AXIS} tickLine={false} axisLine={false} allowDecimals={false} width={44} />
          <Tooltip cursor={{ fill: "rgb(148 163 184 / 0.07)" }} isAnimationActive={false} content={({ active, payload, label }) => active && payload?.length ? (
            <div className="rounded-md border border-line bg-raised px-2.5 py-2 text-xs shadow-xl">
              <p className="mb-1 text-ink-2">{formatFull(Number(label) * 1000)}</p>
              <p><span className="tabular font-semibold">{formatNumber(Number(payload[0].payload.flagged))}</span> <span className="text-ink-2">flagged</span></p>
              <p><span className="tabular font-semibold">{formatNumber(Number(payload[0].payload.other))}</span> <span className="text-ink-2">other records</span></p>
              <p><span className="tabular font-semibold">{formatNumber(Number(payload[0].payload.auth_failures))}</span> <span className="text-ink-2">authentication failures</span></p>
            </div>
          ) : null} />
          <Bar dataKey="other" stackId="a" fill="#3b82f6" fillOpacity={0.45} isAnimationActive={false} maxBarSize={28} />
          <Bar dataKey="flagged" stackId="a" fill="#fb923c" isAnimationActive={false} maxBarSize={28} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
