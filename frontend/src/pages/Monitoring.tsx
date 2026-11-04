import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Download, FlaskConical, Pause, Play, Radio } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { EventInspector } from "../components/EventInspector";
import { EventsTable, type SortState } from "../components/EventsTable";
import { Button, Card, DemoTag, EmptyState, ErrorState, Mono, PageHeader, Pagination, SearchInput, Segmented, Select, TableSkeleton, useToast } from "../components/ui";
import { api, downloadUrl, errorMessage } from "../lib/api";
import { useAuth } from "../lib/auth";
import { cn, EVENT_STATUS_LABEL, formatShortTime, humanize, SEVERITIES, SEVERITY_COLOR, SEVERITY_LABEL } from "../lib/format";
import type { Page, SecurityEvent } from "../lib/types";

type Window = "1h" | "24h" | "7d" | "30d" | "all";
const WINDOWS: { value: Window; label: string }[] = [{ value: "1h", label: "1h" }, { value: "24h", label: "24h" }, { value: "7d", label: "7d" }, { value: "30d", label: "30d" }, { value: "all", label: "All" }];
const HOURS: Record<Exclude<Window, "all">, number> = { "1h": 1, "24h": 24, "7d": 168, "30d": 720 };
const PAGE_SIZE = 25;

/** Polls for rows the server stored since the last check, so every entry is a real stored event. */
function LiveFeed({ onOpen, onNew }: { onOpen: (id: string) => void; onNew: (ids: string[]) => void }) {
  const [running, setRunning] = useState(true);
  const [feed, setFeed] = useState<SecurityEvent[]>([]);
  const since = useRef(new Date(Date.now() - 2000).toISOString());
  const client = useQueryClient();
  const query = useQuery({
    queryKey: ["events", "live"],
    queryFn: () => api<Page<SecurityEvent>>("/events", { params: { since: since.current, page_size: 25, sort: "occurred_at", order: "desc" } }),
    refetchInterval: running ? 4000 : false,
    gcTime: 0,
  });
  useEffect(() => {
    const items = query.data?.items;
    if (!items?.length) return;
    since.current = new Date().toISOString();
    setFeed((current) => {
      const known = new Set(current.map((item) => item.id));
      const fresh = items.filter((item) => !known.has(item.id));
      if (!fresh.length) return current;
      onNew(fresh.map((item) => item.id));
      void client.invalidateQueries({ queryKey: ["events", "list"] });
      void client.invalidateQueries({ queryKey: ["dashboard"] });
      return [...fresh, ...current].slice(0, 30);
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query.data]);
  return (
    <Card className="xl:sticky xl:top-[68px]" title={<span className="flex items-center gap-2"><Radio size={14} className={running ? "text-ok" : "text-ink-3"} />Live event feed</span>}
      subtitle={running ? "Checks for new stored events every 4 seconds" : "Paused"}
      actions={<Button size="sm" icon={running ? Pause : Play} onClick={() => setRunning(!running)}>{running ? "Pause" : "Resume"}</Button>} bodyClass="">
      {query.isError && <p role="alert" className="px-4 pt-3 text-xs text-[#fca5a5]">The feed could not reach the server: {errorMessage(query.error)}</p>}
      {feed.length === 0 ? (
        <EmptyState icon={Activity} title="Waiting for new events">Only events that arrive while this page is open appear here. Sources are log uploads, the ingestion API and injected test events.</EmptyState>
      ) : (
        <ul className="max-h-[60vh] overflow-y-auto">
          {feed.map((event) => (
            <li key={event.id} className="animate-arrive border-b border-line-soft last:border-0">
              <button type="button" onClick={() => onOpen(event.id)} className="w-full px-4 py-2 text-left hover:bg-raised/60">
                <span className="flex items-center gap-2">
                  <span className="size-1.5 rounded-[1px]" style={{ backgroundColor: SEVERITY_COLOR[event.severity] }} title={event.severity} />
                  <Mono className="text-ink">{event.ref}</Mono>{event.is_demo && <DemoTag />}
                  <span className="tabular ml-auto text-2xs text-ink-3">{formatShortTime(event.occurred_at)}</span>
                </span>
                <span className="mt-0.5 line-clamp-2 block text-xs text-ink-2">{event.description}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

export default function Monitoring() {
  const { canWrite } = useAuth();
  const toast = useToast();
  const [params, setParams] = useSearchParams();
  const [search, setSearch] = useState("");
  const [term, setTerm] = useState("");
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [status, setStatus] = useState("");
  const [windowKey, setWindowKey] = useState<Window>("7d");
  const [sort, setSort] = useState<SortState>({ sort: "occurred_at", order: "desc" });
  const [page, setPage] = useState(1);
  const [highlight, setHighlight] = useState<Set<string>>(new Set());
  const selected = params.get("event");
  useEffect(() => { const timer = setTimeout(() => { setTerm(search); setPage(1); }, 250); return () => clearTimeout(timer); }, [search]);
  const start = windowKey === "all" ? undefined : new Date(Math.floor(Date.now() / 60000) * 60000 - HOURS[windowKey] * 3600 * 1000).toISOString();
  const filters = { q: term, severity: severity ? [severity] : undefined, category: category ? [category] : undefined, status: status ? [status] : undefined, start };
  const facets = useQuery({ queryKey: ["events", "facets"], queryFn: () => api<{ categories: string[] }>("/events/facets") });
  const query = useQuery({
    queryKey: ["events", "list", filters, sort, page],
    queryFn: () => api<Page<SecurityEvent>>("/events", { params: { ...filters, ...sort, page, page_size: PAGE_SIZE } }),
    placeholderData: (previous) => previous,
  });
  const inject = useMutation({
    mutationFn: () => api<SecurityEvent>("/events/simulate", { method: "POST" }),
    onSuccess: (event) => toast.show(`Synthetic event ${event.ref} added.`, "info"),
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const open = (id: string | null) => setParams(id ? { event: id } : {}, { replace: !id });
  const filtered = !!(term || severity || category || status);
  const clear = () => { setSearch(""); setSeverity(""); setCategory(""); setStatus(""); setPage(1); };
  return (
    <>
      <PageHeader description="Search and triage stored security events, then open one to see its evidence, risk factors and related activity."
        actions={<>
          {canWrite && <Button icon={FlaskConical} loading={inject.isPending} onClick={() => inject.mutate()} title="Adds one event marked as synthetic demo data">Inject test event</Button>}
          <a className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-raised px-3 text-sm font-medium hover:bg-[#1b2a40]" href={downloadUrl("/events/export", { q: term, severity: severity ? [severity] : undefined, category: category ? [category] : undefined, status: status ? [status] : undefined, start })}><Download size={14} /> Export CSV</a>
        </>} />
      <div className="grid items-start gap-3 xl:grid-cols-[1fr_290px]">
        <Card bodyClass="" className="order-2 xl:order-1">
          <div className="flex flex-wrap items-center gap-2 border-b border-line-soft p-3">
            <SearchInput className="min-w-48 flex-1" value={search} onChange={setSearch} placeholder="Search description, ID, IP, account or type" />
            <Select aria-label="Severity" className="w-36" value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }}>
              <option value="">All severities</option>{SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}
            </Select>
            <Select aria-label="Category" className="w-40" value={category} onChange={(e) => { setCategory(e.target.value); setPage(1); }}>
              <option value="">All categories</option>{facets.data?.categories.map((c) => <option key={c} value={c}>{humanize(c)}</option>)}
            </Select>
            <Select aria-label="Investigation status" className="w-36" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
              <option value="">All statuses</option>{Object.entries(EVENT_STATUS_LABEL).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </Select>
            <Segmented label="Time window" value={windowKey} options={WINDOWS} onChange={(value) => { setWindowKey(value); setPage(1); }} />
          </div>
          <div className={cn(query.isFetching && !query.isLoading && "opacity-70 transition-opacity")}>
            {query.isLoading ? <TableSkeleton rows={14} /> : query.isError ? <ErrorState error={query.error} retry={() => void query.refetch()} /> : !query.data?.items.length ? (
              <EmptyState icon={Activity} title={filtered ? "No events match these filters" : "No events in this time window"} action={filtered ? <Button size="sm" onClick={clear}>Clear filters</Button> : undefined}>
                {filtered ? "Try a wider search or time window." : "Try a longer time window, upload a log file or connect the ingestion API."}
              </EmptyState>
            ) : (
              <>
                <EventsTable events={query.data.items} sort={sort} onSort={(next) => { setSort(next); setPage(1); }} onOpen={open} highlight={highlight} narrow />
                <Pagination page={page} pageSize={PAGE_SIZE} total={query.data.total} onChange={setPage} />
              </>
            )}
          </div>
        </Card>
        <div className="order-1 xl:order-2"><LiveFeed onOpen={open} onNew={(ids) => setHighlight(new Set(ids))} /></div>
      </div>
      {selected && <EventInspector eventId={selected} onClose={() => open(null)} onOpenEvent={open} />}
    </>
  );
}
