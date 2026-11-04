import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, ArrowLeft, Check, FileText, Link2, MessageSquare, Pencil, Plus, Search, StickyNote, Trash2, Unlink } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { EventInspector } from "../components/EventInspector";
import { IncidentForm } from "../components/IncidentForm";
import { Button, Card, ConfirmDialog, DemoTag, EmptyState, ErrorState, IconButton, Input, Modal, Mono, Notice, SeverityBadge, Select, Skeleton, Textarea, useToast } from "../components/ui";
import { api, errorMessage } from "../lib/api";
import { useAuth } from "../lib/auth";
import { cn, formatDateTime, formatFull, INCIDENT_STATUSES, INCIDENT_STATUS_LABEL, initials, timeAgo } from "../lib/format";
import type { Conversation, IncidentDetail as Detail, Page, ReportDetail, SecurityEvent, User } from "../lib/types";

function StatusStepper({ status, disabled, onChange }: { status: string; disabled: boolean; onChange: (status: string) => void }) {
  const current = INCIDENT_STATUSES.indexOf(status as (typeof INCIDENT_STATUSES)[number]);
  return (
    <ol className="flex flex-wrap gap-1" aria-label="Incident status">
      {INCIDENT_STATUSES.map((step, index) => {
        const reached = index <= current;
        return (
          <li key={step} className="min-w-20 flex-1">
            <button type="button" disabled={disabled || step === status} aria-current={step === status ? "step" : undefined} onClick={() => onChange(step)} title={step === status ? "Current status" : `Change status to ${INCIDENT_STATUS_LABEL[step]}`}
              className={cn("group w-full text-left disabled:cursor-default", !disabled && step !== status && "hover:opacity-80")}>
              <span className={cn("block h-1 rounded-full", reached ? "bg-cyan" : "bg-raised")} />
              <span className={cn("mt-1 flex items-center gap-1 text-xs", step === status ? "font-semibold text-ink" : reached ? "text-ink-2" : "text-ink-3")}>
                {reached && step !== status && <Check size={11} />}{INCIDENT_STATUS_LABEL[step]}
              </span>
            </button>
          </li>
        );
      })}
    </ol>
  );
}

function LinkEventsModal({ incident, onClose }: { incident: Detail; onClose: () => void }) {
  const toast = useToast();
  const client = useQueryClient();
  const [search, setSearch] = useState("");
  const [term, setTerm] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  useEffect(() => { const timer = setTimeout(() => setTerm(search), 250); return () => clearTimeout(timer); }, [search]);
  const linked = new Set(incident.events.map((event) => event.id));
  const query = useQuery({ queryKey: ["events", "picker", term], queryFn: () => api<Page<SecurityEvent>>("/events", { params: { q: term, page_size: 30 } }) });
  const link = useMutation({
    mutationFn: () => api(`/incidents/${incident.id}/events`, { method: "POST", body: { event_ids: [...selected] } }),
    onSuccess: () => { toast.show(`Linked ${selected.size} event${selected.size === 1 ? "" : "s"}.`); void client.invalidateQueries({ queryKey: ["incident", incident.id] }); onClose(); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const toggle = (id: string) => setSelected((current) => { const next = new Set(current); if (next.has(id)) next.delete(id); else next.add(id); return next; });
  return (
    <Modal title="Link security events" width="max-w-2xl" onClose={onClose} footer={<><span className="mr-auto self-center text-xs text-ink-3">{selected.size} selected</span><Button onClick={onClose}>Cancel</Button><Button variant="primary" disabled={!selected.size} loading={link.isPending} onClick={() => link.mutate()}>Link events</Button></>}>
      <div className="relative mb-2"><Search size={14} className="absolute top-2 left-2.5 text-ink-3" /><Input autoFocus aria-label="Search events" className="pl-8" placeholder="Search by ID, IP, account or description" value={search} onChange={(e) => setSearch(e.target.value)} /></div>
      <div className="max-h-80 overflow-y-auto rounded-md border border-line-soft">
        {query.isLoading && <div className="space-y-2 p-3"><Skeleton /><Skeleton /><Skeleton /></div>}
        {query.isError && <ErrorState compact error={query.error} />}
        {query.data?.items.length === 0 && <p className="p-5 text-center text-xs text-ink-3">No events found.</p>}
        {query.data?.items.map((event) => (
          <label key={event.id} className={cn("flex items-center gap-2.5 border-b border-line-soft px-3 py-1.5 last:border-0", linked.has(event.id) ? "opacity-50" : "cursor-pointer hover:bg-raised/50")}>
            <input type="checkbox" disabled={linked.has(event.id)} checked={linked.has(event.id) || selected.has(event.id)} onChange={() => toggle(event.id)} className="accent-[#3b82f6]" />
            <SeverityBadge severity={event.severity} />
            <Mono className="text-ink-2">{event.ref}</Mono>
            <span className="min-w-0 flex-1 truncate text-xs">{event.description}</span>
            {event.is_demo && <DemoTag />}
            {linked.has(event.id) && <span className="text-2xs text-ink-3">Linked</span>}
          </label>
        ))}
      </div>
    </Modal>
  );
}

const ACTIVITY_DOT: Record<string, string> = { created: "bg-cyan", status_changed: "bg-primary", severity_changed: "bg-sev-high", note_added: "bg-ok" };

export default function IncidentDetail() {
  const { id = "" } = useParams();
  const { canWrite } = useAuth();
  const toast = useToast();
  const client = useQueryClient();
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const [editing, setEditing] = useState(false);
  const [linking, setLinking] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [note, setNote] = useState("");
  const query = useQuery({ queryKey: ["incident", id], queryFn: () => api<Detail>(`/incidents/${id}`) });
  const members = useQuery({ queryKey: ["members"], queryFn: () => api<User[]>("/workspace/members") });
  const refresh = () => { void client.invalidateQueries({ queryKey: ["incident", id] }); void client.invalidateQueries({ queryKey: ["incidents"] }); void client.invalidateQueries({ queryKey: ["dashboard"] }); };
  const update = useMutation({
    mutationFn: (body: Record<string, unknown>) => api<Detail>(`/incidents/${id}`, { method: "PATCH", body }),
    onSuccess: () => { toast.show("Incident updated."); refresh(); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const addNote = useMutation({
    mutationFn: () => api(`/incidents/${id}/notes`, { method: "POST", body: { body: note } }),
    onSuccess: () => { setNote(""); toast.show("Note added."); refresh(); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const unlink = useMutation({
    mutationFn: (eventId: string) => api(`/incidents/${id}/events/${eventId}`, { method: "DELETE" }),
    onSuccess: () => { toast.show("Event unlinked."); refresh(); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const remove = useMutation({
    mutationFn: () => api(`/incidents/${id}`, { method: "DELETE" }),
    onSuccess: () => { toast.show("Incident deleted."); void client.invalidateQueries({ queryKey: ["incidents"] }); navigate("/incidents"); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const report = useMutation({
    mutationFn: () => api<ReportDetail>("/reports", { method: "POST", body: { report_type: "incident_investigation", incident_id: id } }),
    onSuccess: (created) => navigate(`/reports/${created.id}`),
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const ask = useMutation({
    mutationFn: () => api<Conversation>("/ai/conversations", { method: "POST", body: { title: `Investigate ${query.data?.ref}`, context_type: "incident", context_id: id } }),
    onSuccess: (conversation) => navigate(`/analyst?conversation=${conversation.id}`),
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const back = <Link to="/incidents" className="mb-3 inline-flex items-center gap-1 text-xs text-ink-2 hover:text-ink"><ArrowLeft size={13} /> Incident Management</Link>;
  if (query.isLoading) return <div className="space-y-3" role="status" aria-label="Loading">{back}<Skeleton className="h-28" /><Skeleton className="h-64" /></div>;
  if (query.isError) return <>{back}<Card><ErrorState error={query.error} retry={() => void query.refetch()} /></Card></>;
  const incident = query.data!;
  const openEvent = params.get("event");
  const setEvent = (eventId: string | null) => setParams(eventId ? { event: eventId } : {}, { replace: !eventId });
  return (
    <div>
      {back}
      <Card className="mb-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1 basis-96">
            <div className="flex flex-wrap items-center gap-2"><Mono className="text-ink-2">{incident.ref}</Mono><SeverityBadge severity={incident.severity} />{incident.is_demo && <DemoTag label="Demo data" />}</div>
            <h2 className="mt-1.5 text-lg leading-snug font-semibold tracking-tight">{incident.title}</h2>
            <p className="mt-1 max-w-3xl text-sm whitespace-pre-wrap text-ink-2">{incident.description || <span className="text-ink-3">No description.</span>}</p>
          </div>
          {canWrite && (
            <div className="flex flex-wrap gap-2">
              <Button icon={MessageSquare} loading={ask.isPending} onClick={() => ask.mutate()}>Ask analyst</Button>
              <Button icon={FileText} loading={report.isPending} onClick={() => report.mutate()}>Create report</Button>
              <Button icon={Pencil} onClick={() => setEditing(true)}>Edit</Button>
              <Button variant="danger" icon={Trash2} onClick={() => setDeleting(true)}>Delete</Button>
            </div>
          )}
        </div>
        <div className="mt-4"><StatusStepper status={incident.status} disabled={!canWrite || update.isPending} onChange={(status) => update.mutate({ status })} /></div>
        <dl className="mt-4 grid gap-3 border-t border-line-soft pt-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <dt className="mb-1 text-ink-3">Assigned analyst</dt>
            <dd>{canWrite ? (
              <Select aria-label="Assigned analyst" value={incident.assignee?.id ?? ""} disabled={update.isPending} onChange={(e) => update.mutate({ assignee_id: e.target.value || null })}>
                <option value="">Unassigned</option>{members.data?.filter((m) => m.is_active).map((m) => <option key={m.id} value={m.id}>{m.full_name}</option>)}
              </Select>
            ) : incident.assignee?.full_name ?? "Unassigned"}</dd>
          </div>
          <div><dt className="text-ink-3">Created</dt><dd className="mt-1">{formatFull(incident.created_at)}</dd></div>
          <div><dt className="text-ink-3">Last updated</dt><dd className="mt-1">{formatFull(incident.updated_at)} ({timeAgo(incident.updated_at)})</dd></div>
          <div><dt className="text-ink-3">Linked events</dt><dd className="tabular mt-1">{incident.events.length}</dd></div>
        </dl>
      </Card>
      <div className="grid items-start gap-3 xl:grid-cols-[1fr_360px]">
        <div className="min-w-0 space-y-3">
          <Card title={`Related events (${incident.events.length})`} bodyClass="" actions={canWrite && <Button size="sm" icon={Link2} onClick={() => setLinking(true)}>Link events</Button>}>
            {incident.events.length === 0 ? <EmptyState icon={Link2} title="No events linked">Link events to keep the evidence for this investigation together.</EmptyState> : (
              <ul>
                {incident.events.map((event) => (
                  <li key={event.id} className="flex items-center gap-2.5 border-b border-line-soft px-4 py-2 last:border-0 hover:bg-raised/40">
                    <SeverityBadge severity={event.severity} />
                    <button type="button" onClick={() => setEvent(event.id)} className="min-w-0 flex-1 text-left">
                      <span className="flex items-center gap-2"><Mono className="text-cyan">{event.ref}</Mono><span className="tabular text-2xs text-ink-3">{formatDateTime(event.occurred_at)}</span></span>
                      <span className="block truncate text-xs text-ink-2">{event.description}</span>
                    </button>
                    {canWrite && <IconButton label={`Unlink ${event.ref}`} icon={Unlink} className="size-7" onClick={() => unlink.mutate(event.id)} />}
                  </li>
                ))}
              </ul>
            )}
          </Card>
          <Card title={`Investigation notes (${incident.notes.length})`}>
            {canWrite && (
              <form className="mb-3" onSubmit={(event) => { event.preventDefault(); if (note.trim()) addNote.mutate(); }}>
                <Textarea aria-label="New investigation note" rows={3} placeholder="Record what you checked, what you found and what you ruled out" value={note} onChange={(e) => setNote(e.target.value)} />
                <div className="mt-2 flex justify-end"><Button type="submit" size="sm" variant="primary" icon={Plus} disabled={!note.trim()} loading={addNote.isPending}>Add note</Button></div>
              </form>
            )}
            {incident.notes.length === 0 ? <p className="flex items-center gap-2 text-xs text-ink-3"><StickyNote size={14} /> No notes yet.</p> : (
              <ul className="space-y-3">
                {incident.notes.map((item) => (
                  <li key={item.id} className="flex gap-2.5">
                    <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-raised text-[9px] font-semibold text-cyan">{initials(item.author?.full_name ?? "?")}</span>
                    <div className="min-w-0 flex-1">
                      <p className="text-xs"><span className="font-medium">{item.author?.full_name ?? "Former user"}</span> <span className="text-ink-3">{formatFull(item.created_at)}</span></p>
                      <p className="mt-0.5 text-sm break-words whitespace-pre-wrap text-ink-2">{item.body}</p>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </div>
        <Card title={<span className="flex items-center gap-2"><Activity size={14} className="text-ink-3" />Activity timeline</span>}>
          <ol className="relative space-y-3 border-l border-line pl-4">
            {incident.activity.map((item) => (
              <li key={item.id} className="relative">
                <span className={cn("absolute top-1 -left-[20.5px] size-2 rounded-full ring-2 ring-card", ACTIVITY_DOT[item.action] ?? "bg-ink-3")} aria-hidden />
                <p className="text-xs break-words text-ink">{item.detail}</p>
                <p className="text-2xs text-ink-3">{item.actor?.full_name ?? "System"} · {formatDateTime(item.created_at)}</p>
              </li>
            ))}
          </ol>
        </Card>
      </div>
      {update.isError && <div className="mt-3"><Notice tone="crit">{errorMessage(update.error)}</Notice></div>}
      {editing && <IncidentForm initial={{ id: incident.id, title: incident.title, description: incident.description, severity: incident.severity, status: incident.status, assignee_id: incident.assignee?.id }} onClose={() => setEditing(false)} />}
      {linking && <LinkEventsModal incident={incident} onClose={() => setLinking(false)} />}
      {deleting && <ConfirmDialog title={`Delete incident ${incident.ref}?`} loading={remove.isPending} onCancel={() => setDeleting(false)} onConfirm={() => remove.mutate()}>Its notes and timeline will be permanently removed. Linked security events are kept.</ConfirmDialog>}
      {openEvent && <EventInspector eventId={openEvent} onClose={() => setEvent(null)} onOpenEvent={setEvent} />}
    </div>
  );
}
