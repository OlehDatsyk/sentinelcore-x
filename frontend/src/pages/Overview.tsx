import { useQuery } from "@tanstack/react-query";
import { Activity, ArrowDownRight, ArrowUpRight, CheckCircle2, CircleSlash, Database, FlaskConical, Gauge, Minus, Server, ShieldAlert, Siren, TriangleAlert, XCircle, Zap, type LucideIcon } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ActivityChart, SeverityBars, SeverityLegend } from "../components/charts";
import { EventInspector } from "../components/EventInspector";
import { EventsTable, type SortState } from "../components/EventsTable";
import { CountryList, ThreatMap } from "../components/ThreatMap";
import { Card, DemoTag, EmptyState, ErrorState, HelpTip, Pagination, SearchInput, Segmented, Select, Skeleton, TableSkeleton } from "../components/ui";
import { api } from "../lib/api";
import { cn, formatNumber, formatShortTime, humanize, SEVERITIES, SEVERITY_LABEL, timeAgo } from "../lib/format";
import type { DashboardSummary, GeoActivity, HealthComponent, Page, SecurityEvent, SystemHealth, TimeSeries } from "../lib/types";

type Range = "24h" | "7d" | "30d";
const RANGES: { value: Range; label: string }[] = [{ value: "24h", label: "24 hours" }, { value: "7d", label: "7 days" }, { value: "30d", label: "30 days" }];

function TrendLine({ change, previous, upIsBad = true, unit = "%" }: { change: number | null; previous?: number; upIsBad?: boolean; unit?: string }) {
  if (change === null) return <span className="text-ink-3">No earlier data to compare</span>;
  if (change === 0) return <span className="inline-flex items-center gap-1 text-ink-3"><Minus size={12} /> No change vs prior 7 days</span>;
  const up = change > 0;
  const bad = up === upIsBad;
  const Icon = up ? ArrowUpRight : ArrowDownRight;
  return (
    <span className={cn("inline-flex items-center gap-0.5", bad ? "text-[#fca5a5]" : "text-[#86efac]")}>
      <Icon size={13} /><span className="tabular font-medium">{Math.abs(change)}{unit}</span>
      <span className="ml-1 text-ink-3">vs prior 7 days{previous !== undefined ? ` (${formatNumber(previous)})` : ""}</span>
    </span>
  );
}

function Kpi({ label, value, icon: Icon, description, footer, accent, help }: { label: string; value: string; icon: LucideIcon; description: string; footer: ReactNode; accent?: string; help?: ReactNode }) {
  return (
    <div className="min-w-0 rounded-lg border border-line bg-card p-3.5">
      <div className="flex items-start justify-between gap-2">
        <p className="flex items-center gap-1.5 text-xs font-medium text-ink-2">{label}{help && <HelpTip text={help} />}</p>
        <Icon size={15} className={accent ?? "text-ink-3"} />
      </div>
      <p className="tabular mt-1.5 text-[26px] leading-none font-semibold tracking-tight">{value}</p>
      <p className="mt-1.5 truncate text-xs text-ink-3" title={description}>{description}</p>
      <p className="mt-2 truncate border-t border-line-soft pt-2 text-2xs">{footer}</p>
    </div>
  );
}

function KpiRow({ data }: { data: DashboardSummary }) {
  const score = data.security_score;
  const scoreChange = score.current - score.previous;
  return (
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
      <Kpi label="Total Security Events" value={formatNumber(data.total_events.current)} icon={Activity} accent="text-primary" description="Recorded in the last 7 days" footer={<TrendLine change={data.total_events.change_pct} previous={data.total_events.previous} />} />
      <Kpi label="Active Threats" value={formatNumber(data.active_threats.current)} icon={ShieldAlert} accent="text-sev-high" description="High or critical, still open" footer={<TrendLine change={data.active_threats.change_pct} previous={data.active_threats.previous} />} />
      <Kpi label="Critical Incidents" value={formatNumber(data.critical_incidents.current)} icon={Siren} accent="text-crit" description="Active, rated high or critical" footer={<span className="text-ink-3"><span className="tabular font-medium text-ink-2">{data.critical_incidents.new_this_week}</span> opened in the last 7 days</span>} />
      <Kpi label="Protected Assets" value={formatNumber(data.protected_assets.current)} icon={Server} accent="text-cyan" description="Systems in the asset inventory" footer={<span className="text-ink-3"><span className="tabular font-medium text-ink-2">{data.protected_assets.critical}</span> rated critical</span>} />
      <Kpi label="System Security Score" value={String(score.current)} icon={Gauge} accent={score.current >= 75 ? "text-ok" : score.current >= 50 ? "text-warn" : "text-crit"} description="From open events and incidents"
        footer={<TrendLine change={scoreChange} upIsBad={false} unit=" pts" />}
        help={<>An indicator, not a certification. Starts at 100, minus capped penalties:<ul className="mt-1 space-y-0.5">{score.factors.map((f) => <li key={f.label} className="flex justify-between gap-2"><span>{f.label} ({f.value})</span><span className="tabular text-ink">-{f.penalty}</span></li>)}</ul></>} />
    </div>
  );
}

function KpiSkeleton() {
  return <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5" role="status" aria-label="Loading summary">{Array.from({ length: 5 }, (_, i) => <Skeleton key={i} className="h-[118px] rounded-lg" />)}</div>;
}

function ActivityCard() {
  const [range, setRange] = useState<Range>("7d");
  const query = useQuery({ queryKey: ["dashboard", "timeseries", range], queryFn: () => api<TimeSeries>("/dashboard/timeseries", { params: { range } }), placeholderData: (previous) => previous });
  const hasData = query.data?.points.some((point) => SEVERITIES.some((s) => point[s] > 0));
  return (
    <Card title="Security activity" subtitle="Events over time, by severity" className="xl:col-span-2" actions={<Segmented label="Time range" value={range} options={RANGES} onChange={setRange} />}>
      <div className="mb-2"><SeverityLegend /></div>
      {query.isLoading ? <Skeleton className="h-[260px]" /> : query.isError ? <ErrorState compact error={query.error} retry={() => void query.refetch()} /> : !hasData ? (
        <EmptyState icon={Activity} title="No events in this period">Events appear here after you upload logs or connect the ingestion API.</EmptyState>
      ) : <ActivityChart points={query.data!.points} stepSeconds={query.data!.step_seconds} />}
    </Card>
  );
}

function SeverityCard() {
  const [range, setRange] = useState<Range>("7d");
  const query = useQuery({ queryKey: ["dashboard", "severity", range], queryFn: () => api<{ counts: Record<string, number> }>("/dashboard/severity", { params: { range } }), placeholderData: (previous) => previous });
  return (
    <Card title="Threat severity distribution" actions={<Segmented label="Severity time range" value={range} options={RANGES.map((r) => ({ ...r, label: r.value }))} onChange={setRange} />}>
      {query.isLoading ? <div className="space-y-3"><Skeleton className="h-8" /><Skeleton className="h-8" /><Skeleton className="h-8" /></div> : query.isError ? <ErrorState compact error={query.error} /> : <SeverityBars counts={query.data!.counts} />}
    </Card>
  );
}

function MapCard() {
  const [range, setRange] = useState<Range>("30d");
  const query = useQuery({ queryKey: ["dashboard", "geo", range], queryFn: () => api<GeoActivity>("/dashboard/geo", { params: { range } }), placeholderData: (previous) => previous });
  const data = query.data;
  return (
    <Card title={<span className="flex items-center gap-2">Threat activity map {data?.contains_demo && <DemoTag label="Demo data" />}</span>} subtitle="Approximate source country of events. This is not attribution." className="xl:col-span-2" actions={<Segmented label="Map time range" value={range} options={RANGES.map((r) => ({ ...r, label: r.value }))} onChange={setRange} />}>
      {query.isLoading ? <Skeleton className="h-72" /> : query.isError ? <ErrorState compact error={query.error} /> : !data?.countries.length ? (
        <EmptyState icon={Activity} title="No location data in this period">Country data comes from events ingested with a country code. {data?.events_without_location ? `${formatNumber(data.events_without_location)} events have no location.` : ""}</EmptyState>
      ) : (
        <div className="grid gap-4 lg:grid-cols-[1fr_200px]">
          <ThreatMap countries={data.countries} />
          <div>
            <p className="mb-2 text-2xs font-semibold tracking-wide text-ink-3 uppercase">Most active</p>
            <CountryList countries={data.countries} />
            <p className="mt-3 text-2xs leading-relaxed text-ink-3">
              {data.contains_demo && <>Countries on synthetic events are illustrative labels and are not verified threat intelligence. </>}
              A source location can be a proxy or VPN, so it does not identify who is responsible. {data.events_without_location > 0 && `${formatNumber(data.events_without_location)} events have no location.`}
            </p>
          </div>
        </div>
      )}
    </Card>
  );
}

const STATUS: Record<HealthComponent["status"], { label: string; icon: LucideIcon; className: string }> = {
  operational: { label: "Operational", icon: CheckCircle2, className: "text-ok" },
  degraded: { label: "Degraded", icon: TriangleAlert, className: "text-warn" },
  down: { label: "Down", icon: XCircle, className: "text-crit" },
  idle: { label: "Idle", icon: CircleSlash, className: "text-ink-3" },
  demo: { label: "Demo mode", icon: FlaskConical, className: "text-warn" },
};
const COMPONENT_ICON: Record<string, LucideIcon> = { api: Zap, database: Database, log_ingestion: Activity, ai: ShieldAlert, background: Server };

function HealthCard() {
  const query = useQuery({ queryKey: ["health"], queryFn: () => api<SystemHealth>("/system/health"), refetchInterval: 30_000 });
  return (
    <Card title="System health" subtitle={query.data ? `Checked live at ${formatShortTime(query.data.checked_at)}` : "Checking"} bodyClass="px-4 py-1">
      {query.isLoading && <div className="space-y-3 py-3"><Skeleton /><Skeleton /><Skeleton /></div>}
      {query.isError && <ErrorState compact error={query.error} retry={() => void query.refetch()} />}
      <ul>
        {query.data?.components.map((component) => {
          const status = STATUS[component.status];
          const Icon = COMPONENT_ICON[component.key] ?? Server;
          return (
            <li key={component.key} className="flex items-center gap-2.5 border-b border-line-soft py-2.5 last:border-0">
              <Icon size={14} className="text-ink-3" />
              <div className="min-w-0 flex-1">
                <p className="text-xs font-medium">{component.name}</p>
                <p className="truncate text-2xs text-ink-3" title={component.detail}>{component.detail}</p>
              </div>
              <span className={cn("inline-flex items-center gap-1 text-2xs font-medium whitespace-nowrap", status.className)}><status.icon size={12} />{status.label}</span>
            </li>
          );
        })}
      </ul>
    </Card>
  );
}

function RecentEvents() {
  const [search, setSearch] = useState("");
  const [term, setTerm] = useState("");
  const [severity, setSeverity] = useState("");
  const [eventType, setEventType] = useState("");
  const [sort, setSort] = useState<SortState>({ sort: "occurred_at", order: "desc" });
  const [page, setPage] = useState(1);
  const [params, setParams] = useSearchParams();
  useEffect(() => { const timer = setTimeout(() => { setTerm(search); setPage(1); }, 250); return () => clearTimeout(timer); }, [search]);
  const facets = useQuery({ queryKey: ["events", "facets"], queryFn: () => api<{ event_types: string[] }>("/events/facets") });
  const query = useQuery({
    queryKey: ["events", "recent", term, severity, eventType, sort, page],
    queryFn: () => api<Page<SecurityEvent>>("/events", { params: { q: term, severity: severity ? [severity] : undefined, event_type: eventType ? [eventType] : undefined, ...sort, page, page_size: 10 } }),
    placeholderData: (previous) => previous,
  });
  const selected = params.get("event");
  const open = (id: string | null) => setParams(id ? { event: id } : {}, { replace: !id });
  return (
    <Card title="Recent security events" bodyClass="" actions={
      <>
        <SearchInput className="w-full sm:w-56" value={search} onChange={setSearch} placeholder="Search ID, IP, account" />
        <Select aria-label="Filter by severity" className="w-36" value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }}>
          <option value="">All severities</option>{SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}
        </Select>
        <Select aria-label="Filter by event type" className="w-40" value={eventType} onChange={(e) => { setEventType(e.target.value); setPage(1); }}>
          <option value="">All event types</option>{facets.data?.event_types.map((t) => <option key={t} value={t}>{humanize(t)}</option>)}
        </Select>
        <Link to="/monitoring" className="text-xs font-medium whitespace-nowrap text-cyan hover:underline">Open monitoring</Link>
      </>
    }>
      {query.isLoading ? <TableSkeleton rows={10} /> : query.isError ? <ErrorState error={query.error} retry={() => void query.refetch()} /> : !query.data?.items.length ? (
        <EmptyState icon={Activity} title={term || severity || eventType ? "No events match these filters" : "No security events yet"}>{term || severity || eventType ? "Try clearing the search or filters." : "Upload a log file or connect the ingestion API to start seeing events."}</EmptyState>
      ) : (
        <>
          <EventsTable events={query.data.items} sort={sort} onSort={(next) => { setSort(next); setPage(1); }} onOpen={open} />
          <Pagination page={page} pageSize={10} total={query.data.total} onChange={setPage} />
        </>
      )}
      {selected && <EventInspector eventId={selected} onClose={() => open(null)} onOpenEvent={open} />}
    </Card>
  );
}

export default function Overview() {
  const summary = useQuery({ queryKey: ["dashboard", "summary"], queryFn: () => api<DashboardSummary>("/dashboard/summary"), refetchInterval: 60_000 });
  return (
    <div className="space-y-3">
      {summary.isLoading ? <KpiSkeleton /> : summary.isError ? <Card><ErrorState error={summary.error} retry={() => void summary.refetch()} /></Card> : <KpiRow data={summary.data!} />}
      <div className="grid gap-3 xl:grid-cols-3"><ActivityCard /><SeverityCard /></div>
      <RecentEvents />
      <div className="grid gap-3 xl:grid-cols-3"><MapCard /><HealthCard /></div>
      <p className="text-center text-2xs text-ink-3">Figures are computed from this workspace's stored records. Last refreshed {summary.dataUpdatedAt ? timeAgo(summary.dataUpdatedAt) : "just now"}.</p>
    </div>
  );
}
