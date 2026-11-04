import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Clock3, Database, FlaskConical, Plus, Radar, ShieldQuestion, Trash2, XCircle } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Button, Card, Chip, ConfirmDialog, DemoTag, EmptyState, ErrorState, Field, IconButton, Input, Modal, Mono, Notice, PageHeader, Pagination, SearchInput, Select, SeverityBadge, TableSkeleton, Tabs, Textarea, useToast } from "../components/ui";
import { api, errorMessage } from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatDateTime, humanize, SEVERITIES, SEVERITY_LABEL } from "../lib/format";
import type { Indicator, IntelSource, IntelStatus, Lookup, Page } from "../lib/types";

type Tab = "investigate" | "indicators" | "history";
const MODE_LABEL = {
  live: { text: "Live provider data", tone: "ok" as const, icon: CheckCircle2 },
  local: { text: "Local checks only", tone: "neutral" as const, icon: ShieldQuestion },
  demo: { text: "Sample data, not verified", tone: "warn" as const, icon: FlaskConical },
};
const SOURCE_STATUS: Record<string, { label: string; tone: "ok" | "warn" | "crit" | "neutral" }> = {
  ok: { label: "Result returned", tone: "ok" }, not_found: { label: "No record", tone: "neutral" }, rate_limited: { label: "Rate limited", tone: "warn" }, unavailable: { label: "Unavailable", tone: "warn" }, error: { label: "Error", tone: "crit" },
};

function SourceCard({ source }: { source: IntelSource }) {
  const status = SOURCE_STATUS[source.status] ?? SOURCE_STATUS.error;
  const data = Object.entries(source.data ?? {}).filter(([key, value]) => key !== "workspace_events" && key !== "indicator_id" && value !== null && value !== undefined && value !== "" && !(Array.isArray(value) && !value.length));
  const events = source.data?.workspace_events;
  return (
    <div className="rounded-md border border-line-soft bg-[#0c1525] p-3">
      <div className="flex flex-wrap items-center gap-2">
        <h4 className="text-sm font-semibold">{source.provider}</h4>
        {source.sample ? <DemoTag label="Sample" /> : source.status === "ok" && source.provider !== "Local analysis" && source.verified && <Chip tone="ok">External source</Chip>}
        <Chip tone={status.tone}>{status.label}</Chip>
        {source.risk && <SeverityBadge severity={source.risk} className="ml-auto" />}
      </div>
      {source.summary && <p className="mt-1.5 text-xs break-words text-ink-2">{source.summary}</p>}
      {data.length > 0 && (
        <dl className="mt-2 grid gap-x-4 gap-y-1 sm:grid-cols-2">
          {data.map(([key, value]) => (
            <div key={key} className="flex justify-between gap-3 border-b border-line-soft py-0.5 text-xs last:border-0">
              <dt className="text-ink-3">{humanize(key)}</dt>
              <dd className="truncate text-right text-ink" title={String(value)}>{Array.isArray(value) ? value.join(", ") : String(value)}</dd>
            </div>
          ))}
        </dl>
      )}
      {events && (
        <div className="mt-2">
          <p className="mb-1 text-xs font-medium text-ink-2">{events.length ? `Seen in ${events.length} recent workspace events` : "Not seen in workspace events"}</p>
          <ul className="space-y-0.5">
            {events.map((event) => (
              <li key={event.id} className="flex items-center gap-2 text-xs">
                <SeverityBadge short severity={event.severity} />
                <Link to={`/monitoring?event=${event.id}`} className="font-mono text-cyan hover:underline">{event.ref}</Link>
                <span className="truncate text-ink-3">{event.event_type}</span>{event.is_demo && <DemoTag />}
                <span className="ml-auto hidden text-2xs text-ink-3 sm:inline">{formatDateTime(event.occurred_at)}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function LookupResult({ lookup }: { lookup: Lookup }) {
  const mode = MODE_LABEL[lookup.mode];
  return (
    <Card title={<span className="flex flex-wrap items-center gap-2"><Mono className="break-all text-ink">{lookup.value}</Mono><Chip>{lookup.indicator_type.toUpperCase()}</Chip></span>} subtitle={`Analysed ${formatDateTime(lookup.created_at)}`}
      actions={<><Chip tone={mode.tone}><mode.icon size={11} />{mode.text}</Chip><SeverityBadge severity={lookup.risk_level} /></>}>
      <div className="space-y-2.5">
        <Notice tone={lookup.mode === "demo" ? "warn" : lookup.mode === "live" ? "info" : "info"}>{lookup.results.note}</Notice>
        {lookup.results.sources.map((source) => <SourceCard key={source.provider} source={source} />)}
      </div>
    </Card>
  );
}

function Investigate() {
  const { canWrite } = useAuth();
  const [params] = useSearchParams();
  const [value, setValue] = useState(params.get("value") ?? "");
  const [type, setType] = useState("");
  const status = useQuery({ queryKey: ["intel", "status"], queryFn: () => api<IntelStatus>("/intel/status") });
  const client = useQueryClient();
  const lookup = useMutation({
    mutationFn: (input: { value: string; type: string }) => api<Lookup>("/intel/lookup", { method: "POST", body: { value: input.value, indicator_type: input.type || null } }),
    onSuccess: () => void client.invalidateQueries({ queryKey: ["intel", "history"] }),
  });
  const run = (next = value) => { if (next.trim()) lookup.mutate({ value: next.trim(), type }); };
  const submit = (event: FormEvent) => { event.preventDefault(); run(); };
  useEffect(() => { const initial = params.get("value"); if (initial && canWrite) lookup.mutate({ value: initial, type: "" }); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, []);
  return (
    <div className="space-y-3">
      <Card>
        <form onSubmit={submit} className="flex flex-wrap items-end gap-2">
          <div className="min-w-64 flex-1"><Field label="Indicator">{(id) => <Input id={id} className="font-mono" placeholder="IP address, domain, URL or file hash" value={value} onChange={(e) => setValue(e.target.value)} />}</Field></div>
          <div className="w-36"><Field label="Type">{(id) => <Select id={id} value={type} onChange={(e) => setType(e.target.value)}><option value="">Auto-detect</option><option value="ip">IP address</option><option value="domain">Domain</option><option value="url">URL</option><option value="hash">File hash</option></Select>}</Field></div>
          <Button type="submit" variant="primary" icon={Radar} loading={lookup.isPending} disabled={!value.trim() || !canWrite}>Analyse</Button>
        </form>
        <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-ink-3">
          <span>Providers:</span>
          <span className="inline-flex items-center gap-1">{status.data?.virustotal ? <CheckCircle2 size={12} className="text-ok" /> : <XCircle size={12} />} VirusTotal</span>
          <span className="inline-flex items-center gap-1">{status.data?.abuseipdb ? <CheckCircle2 size={12} className="text-ok" /> : <XCircle size={12} />} AbuseIPDB</span>
          <Link to="/integrations" className="text-cyan hover:underline">Configure</Link>
        </div>
        {status.data && !status.data.live && (
          <div className="mt-3">
            <Notice tone="warn" title="Demonstration mode">
              No external provider is configured. Real indicators get local checks only and no verdict. These fictional samples show what a result looks like:
              <span className="mt-1.5 flex flex-wrap gap-1.5">
                {status.data.sample_indicators.slice(0, 6).map((sample) => (
                  <button key={sample.value} type="button" disabled={!canWrite} onClick={() => { setValue(sample.value); setType(""); lookup.mutate({ value: sample.value, type: "" }); }} className="max-w-64 truncate rounded border border-line bg-raised px-1.5 py-0.5 font-mono text-2xs text-ink hover:border-warn/50">{sample.value}</button>
                ))}
              </span>
            </Notice>
          </div>
        )}
      </Card>
      {lookup.isError && <Notice tone="crit" title="Lookup failed">{errorMessage(lookup.error)}</Notice>}
      {lookup.data && <LookupResult lookup={lookup.data} />}
      {!lookup.data && !lookup.isPending && !lookup.isError && <Card><EmptyState icon={Radar} title="Enter an indicator to investigate">SentinelCore checks the format, searches your own events and indicator database, then queries any configured provider. Indicators are never opened or resolved from this server.</EmptyState></Card>}
    </div>
  );
}

function AddIndicator({ onClose }: { onClose: () => void }) {
  const toast = useToast();
  const client = useQueryClient();
  const [form, setForm] = useState({ indicator_type: "ip", value: "", risk_level: "medium", source: "Analyst", description: "", tags: "" });
  const save = useMutation({
    mutationFn: () => api("/intel/indicators", { method: "POST", body: { ...form, tags: form.tags.split(",").map((tag) => tag.trim()).filter(Boolean), description: form.description || null } }),
    onSuccess: () => { toast.show("Indicator added."); void client.invalidateQueries({ queryKey: ["intel", "indicators"] }); onClose(); },
  });
  return (
    <Modal title="Add indicator" onClose={onClose} footer={<><Button onClick={onClose}>Cancel</Button><Button type="submit" form="indicator-form" variant="primary" loading={save.isPending}>Add indicator</Button></>}>
      <form id="indicator-form" className="space-y-3" onSubmit={(event) => { event.preventDefault(); save.mutate(); }}>
        {save.error && <Notice tone="crit">{errorMessage(save.error)}</Notice>}
        <div className="grid gap-3 sm:grid-cols-[120px_1fr]">
          <Field label="Type">{(id) => <Select id={id} value={form.indicator_type} onChange={(e) => setForm({ ...form, indicator_type: e.target.value })}><option value="ip">IP address</option><option value="domain">Domain</option><option value="url">URL</option><option value="hash">File hash</option></Select>}</Field>
          <Field label="Value">{(id) => <Input id={id} required className="font-mono" value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} />}</Field>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Risk level">{(id) => <Select id={id} value={form.risk_level} onChange={(e) => setForm({ ...form, risk_level: e.target.value })}>{SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}</Select>}</Field>
          <Field label="Source" hint="Who reported this indicator.">{(id) => <Input id={id} required value={form.source} onChange={(e) => setForm({ ...form, source: e.target.value })} />}</Field>
        </div>
        <Field label="Description">{(id) => <Textarea id={id} rows={2} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />}</Field>
        <Field label="Tags" hint="Separate tags with commas.">{(id) => <Input id={id} value={form.tags} onChange={(e) => setForm({ ...form, tags: e.target.value })} />}</Field>
      </form>
    </Modal>
  );
}

function Indicators() {
  const { canWrite } = useAuth();
  const toast = useToast();
  const client = useQueryClient();
  const [search, setSearch] = useState("");
  const [type, setType] = useState("");
  const [risk, setRisk] = useState("");
  const [page, setPage] = useState(1);
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<Indicator | null>(null);
  const query = useQuery({ queryKey: ["intel", "indicators", search, type, risk, page], queryFn: () => api<Page<Indicator>>("/intel/indicators", { params: { q: search, indicator_type: type, risk_level: risk, page, page_size: 15 } }), placeholderData: (previous) => previous });
  const remove = useMutation({
    mutationFn: (id: string) => api(`/intel/indicators/${id}`, { method: "DELETE" }),
    onSuccess: () => { toast.show("Indicator deleted."); void client.invalidateQueries({ queryKey: ["intel", "indicators"] }); setRemoving(null); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  return (
    <Card title="Threat indicator database" subtitle="Indicators recorded for this workspace. Lookups and risk scoring use them." bodyClass="" actions={canWrite && <Button variant="primary" icon={Plus} onClick={() => setAdding(true)}>Add indicator</Button>}>
      <div className="flex flex-wrap gap-2 border-b border-line-soft p-3">
        <SearchInput className="min-w-48 flex-1" value={search} onChange={(value) => { setSearch(value); setPage(1); }} placeholder="Search indicator value" />
        <Select aria-label="Type" className="w-32" value={type} onChange={(e) => { setType(e.target.value); setPage(1); }}><option value="">All types</option><option value="ip">IP address</option><option value="domain">Domain</option><option value="url">URL</option><option value="hash">File hash</option></Select>
        <Select aria-label="Risk" className="w-36" value={risk} onChange={(e) => { setRisk(e.target.value); setPage(1); }}><option value="">All risk levels</option>{SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}</Select>
      </div>
      {query.isLoading ? <TableSkeleton /> : query.isError ? <ErrorState error={query.error} retry={() => void query.refetch()} /> : !query.data?.items.length ? <EmptyState icon={Database} title="No indicators found">Add indicators from your own investigations and they will inform lookups and event risk scores.</EmptyState> : (
        <>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-left text-xs">
              <thead><tr className="border-b border-line text-2xs tracking-wide text-ink-3 uppercase">{["Indicator", "Type", "Risk", "Source", "Tags", ""].map((label) => <th key={label} scope="col" className="px-3 py-2 font-medium first:pl-4">{label}</th>)}</tr></thead>
              <tbody>
                {query.data.items.map((item) => (
                  <tr key={item.id} className="border-b border-line-soft last:border-0 hover:bg-raised/40">
                    <td className="max-w-80 py-1.5 pr-3 pl-4"><span className="flex items-center gap-1.5"><Mono className="truncate" >{item.value}</Mono>{item.is_demo && <DemoTag label="Sample" />}</span>{item.description && <span className="block truncate text-2xs text-ink-3" title={item.description}>{item.description}</span>}</td>
                    <td className="px-3 py-1.5 text-ink-2 uppercase">{item.indicator_type}</td>
                    <td className="px-3 py-1.5"><SeverityBadge severity={item.risk_level} /></td>
                    <td className="px-3 py-1.5 whitespace-nowrap text-ink-2">{item.source}</td>
                    <td className="px-3 py-1.5"><span className="flex flex-wrap gap-1">{item.tags.map((tag) => <Chip key={tag}>{tag}</Chip>)}</span></td>
                    <td className="px-3 py-1 pr-4 text-right whitespace-nowrap">
                      <Link to={`/intel?value=${encodeURIComponent(item.value)}`} reloadDocument className="mr-1 text-xs font-medium text-cyan hover:underline">Investigate</Link>
                      {canWrite && <IconButton label={`Delete ${item.value}`} icon={Trash2} className="size-7" onClick={() => setRemoving(item)} />}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pagination page={page} pageSize={15} total={query.data.total} onChange={setPage} />
        </>
      )}
      {adding && <AddIndicator onClose={() => setAdding(false)} />}
      {removing && <ConfirmDialog title="Delete this indicator?" loading={remove.isPending} onCancel={() => setRemoving(null)} onConfirm={() => remove.mutate(removing.id)}><Mono className="break-all text-ink">{removing.value}</Mono> will be removed from the database. Events that already mention it are not changed.</ConfirmDialog>}
    </Card>
  );
}

function History() {
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<Lookup | null>(null);
  const query = useQuery({ queryKey: ["intel", "history", search, page], queryFn: () => api<Page<Lookup>>("/intel/lookups", { params: { q: search, page, page_size: 15 } }), placeholderData: (previous) => previous });
  if (open) return <div className="space-y-3"><Button onClick={() => setOpen(null)}>Back to history</Button><LookupResult lookup={open} /></div>;
  return (
    <Card title="Investigation history" subtitle="Each lookup, with the source of its result at that time." bodyClass="" actions={<SearchInput className="w-56" value={search} onChange={(value) => { setSearch(value); setPage(1); }} placeholder="Search history" />}>
      {query.isLoading ? <TableSkeleton /> : query.isError ? <ErrorState error={query.error} retry={() => void query.refetch()} /> : !query.data?.items.length ? <EmptyState icon={Clock3} title="No investigations yet">Lookups you run are saved here.</EmptyState> : (
        <>
          <ul>
            {query.data.items.map((item) => {
              const mode = MODE_LABEL[item.mode];
              return (
                <li key={item.id} className="border-b border-line-soft last:border-0">
                  <button type="button" onClick={() => setOpen(item)} className="flex w-full flex-wrap items-center gap-2 px-4 py-2 text-left hover:bg-raised/40">
                    <SeverityBadge severity={item.risk_level} />
                    <Mono className="min-w-0 flex-1 truncate">{item.value}</Mono>
                    <Chip tone={mode.tone}>{mode.text}</Chip>
                    <span className="tabular text-2xs text-ink-3">{formatDateTime(item.created_at)}</span>
                  </button>
                </li>
              );
            })}
          </ul>
          <Pagination page={page} pageSize={15} total={query.data.total} onChange={setPage} />
        </>
      )}
    </Card>
  );
}

export default function ThreatIntel() {
  const [tab, setTab] = useState<Tab>("investigate");
  return (
    <>
      <PageHeader description="Investigate IP addresses, domains, URLs and file hashes. Each result names its source, and nothing is treated as verified unless a provider returned it." />
      <Tabs value={tab} onChange={setTab} tabs={[{ value: "investigate", label: "Investigate", icon: Radar }, { value: "indicators", label: "Indicator database", icon: Database }, { value: "history", label: "History", icon: Clock3 }]} />
      {tab === "investigate" && <Investigate />}
      {tab === "indicators" && <Indicators />}
      {tab === "history" && <History />}
    </>
  );
}
