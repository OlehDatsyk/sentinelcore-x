import { useQuery } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, ChevronsUpDown, Link2, Plus, Siren } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { IncidentForm } from "../components/IncidentForm";
import { Button, Card, DemoTag, EmptyState, ErrorState, Mono, PageHeader, Pagination, SearchInput, Select, SeverityBadge, StatusBadge, TableSkeleton } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { cn, formatDateTime, INCIDENT_STATUSES, INCIDENT_STATUS_LABEL, initials, SEVERITIES, SEVERITY_LABEL, timeAgo } from "../lib/format";
import type { Incident, Page, User } from "../lib/types";

const PAGE_SIZE = 15;

export default function Incidents() {
  const { canWrite, me } = useAuth();
  const navigate = useNavigate();
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [assignee, setAssignee] = useState("");
  const [sort, setSort] = useState({ sort: "updated_at", order: "desc" });
  const [page, setPage] = useState(1);
  const [creating, setCreating] = useState(false);
  const members = useQuery({ queryKey: ["members"], queryFn: () => api<User[]>("/workspace/members") });
  const query = useQuery({
    queryKey: ["incidents", search, status, severity, assignee, sort, page],
    queryFn: () => api<Page<Incident>>("/incidents", { params: { q: search, status: status ? [status] : undefined, severity: severity ? [severity] : undefined, assignee_id: assignee, ...sort, page, page_size: PAGE_SIZE } }),
    placeholderData: (previous) => previous,
  });
  const filtered = !!(search || status || severity || assignee);
  const header = (key: string, label: string, className?: string) => {
    const active = sort.sort === key;
    const Icon = active ? (sort.order === "asc" ? ArrowUp : ArrowDown) : ChevronsUpDown;
    return (
      <th scope="col" className={cn("px-3 py-2 font-medium", className)} aria-sort={active ? (sort.order === "asc" ? "ascending" : "descending") : "none"}>
        <button type="button" className={cn("inline-flex items-center gap-1 uppercase hover:text-ink", active && "text-ink")} onClick={() => { setSort({ sort: key, order: active && sort.order === "desc" ? "asc" : "desc" }); setPage(1); }}>{label}<Icon size={11} className={active ? "" : "opacity-40"} /></button>
      </th>
    );
  };
  return (
    <>
      <PageHeader description="Track each investigation from first alert to closure, with assignments, notes, linked events and a full change history."
        actions={canWrite && <Button variant="primary" icon={Plus} onClick={() => setCreating(true)}>Create incident</Button>} />
      <Card bodyClass="">
        <div className="flex flex-wrap gap-2 border-b border-line-soft p-3">
          <SearchInput className="min-w-52 flex-1" value={search} onChange={(value) => { setSearch(value); setPage(1); }} placeholder="Search ID, title or description" />
          <Select aria-label="Status" className="w-36" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}><option value="">All statuses</option>{INCIDENT_STATUSES.map((s) => <option key={s} value={s}>{INCIDENT_STATUS_LABEL[s]}</option>)}</Select>
          <Select aria-label="Severity" className="w-36" value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }}><option value="">All severities</option>{SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}</Select>
          <Select aria-label="Assigned analyst" className="w-40" value={assignee} onChange={(e) => { setAssignee(e.target.value); setPage(1); }}>
            <option value="">All analysts</option>{me && <option value={me.user.id}>Assigned to me</option>}<option value="unassigned">Unassigned</option>
            {members.data?.filter((m) => m.id !== me?.user.id).map((m) => <option key={m.id} value={m.id}>{m.full_name}</option>)}
          </Select>
        </div>
        {query.isLoading ? <TableSkeleton /> : query.isError ? <ErrorState error={query.error} retry={() => void query.refetch()} /> : !query.data?.items.length ? (
          <EmptyState icon={Siren} title={filtered ? "No incidents match these filters" : "No incidents yet"} action={!filtered && canWrite ? <Button variant="primary" icon={Plus} onClick={() => setCreating(true)}>Create incident</Button> : undefined}>
            {filtered ? "Try clearing the search or filters." : "Create one here, or from any event in Security Monitoring."}
          </EmptyState>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] text-left text-xs">
                <thead><tr className="border-b border-line text-2xs tracking-wide text-ink-3 uppercase">
                  <th scope="col" className="py-2 pr-3 pl-4 font-medium">ID</th>
                  {header("title", "Title")}{header("severity", "Severity")}{header("status", "Status")}
                  <th scope="col" className="px-3 py-2 font-medium">Analyst</th>
                  <th scope="col" className="px-3 py-2 font-medium">Events</th>
                  {header("created_at", "Created", "hidden lg:table-cell")}{header("updated_at", "Updated", "pr-4")}
                </tr></thead>
                <tbody>
                  {query.data.items.map((incident) => (
                    <tr key={incident.id} onClick={() => navigate(`/incidents/${incident.id}`)} className="cursor-pointer border-b border-line-soft last:border-0 hover:bg-raised/50">
                      <td className="py-2 pr-3 pl-4 whitespace-nowrap"><span className="inline-flex items-center gap-1.5"><Link to={`/incidents/${incident.id}`} onClick={(e) => e.stopPropagation()} className="font-mono text-cyan hover:underline">{incident.ref}</Link>{incident.is_demo && <DemoTag />}</span></td>
                      <td className="max-w-md truncate px-3 py-2 text-sm font-medium" title={incident.title}>{incident.title}</td>
                      <td className="px-3 py-2"><SeverityBadge severity={incident.severity} /></td>
                      <td className="px-3 py-2"><StatusBadge status={incident.status} /></td>
                      <td className="px-3 py-2 whitespace-nowrap">{incident.assignee ? <span className="inline-flex items-center gap-1.5 text-ink-2" title={incident.assignee.email}><span className="flex size-5 items-center justify-center rounded-full bg-raised text-[9px] font-semibold text-cyan">{initials(incident.assignee.full_name)}</span>{incident.assignee.full_name}</span> : <span className="text-ink-3">Unassigned</span>}</td>
                      <td className="px-3 py-2"><span className="tabular inline-flex items-center gap-1 text-ink-2"><Link2 size={11} />{incident.event_count}</span></td>
                      <td className="tabular hidden px-3 py-2 whitespace-nowrap text-ink-3 lg:table-cell"><Mono>{formatDateTime(incident.created_at)}</Mono></td>
                      <td className="px-3 py-2 pr-4 whitespace-nowrap text-ink-2" title={formatDateTime(incident.updated_at)}>{timeAgo(incident.updated_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination page={page} pageSize={PAGE_SIZE} total={query.data.total} onChange={setPage} />
          </>
        )}
      </Card>
      {creating && <IncidentForm onClose={() => setCreating(false)} onSaved={(incident) => navigate(`/incidents/${incident.id}`)} />}
    </>
  );
}
