import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Bot, Link2, MessageSquare, Plus, ShieldQuestion, Sparkles } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, errorMessage } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ANALYSIS_LABEL, cn, EVENT_STATUS_LABEL, formatDateTime, humanize, SEVERITY_COLOR } from "../lib/format";
import type { AnalystAnswer, Conversation, EventDetail, Incident, Page, SecurityEvent } from "../lib/types";
import { AnalystAnswerView, ModeLabel } from "./AIResult";
import { IncidentForm } from "./IncidentForm";
import { Button, DemoTag, Drawer, ErrorState, Field, Modal, Mono, Notice, SeverityBadge, Select, Skeleton, StatusBadge, useToast } from "./ui";

const Row = ({ label, children }: { label: string; children: ReactNode }) => (
  <div className="grid grid-cols-[120px_1fr] gap-2 border-b border-line-soft py-1.5 last:border-0">
    <dt className="text-xs text-ink-3">{label}</dt>
    <dd className="min-w-0 text-xs break-words text-ink">{children ?? <span className="text-ink-3">Not available</span>}</dd>
  </div>
);
const Block = ({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) => (
  <section className="border-b border-line px-4 py-3.5">
    <div className="mb-2 flex items-center justify-between gap-2"><h3 className="text-xs font-semibold tracking-wide text-ink-2 uppercase">{title}</h3>{action}</div>
    {children}
  </section>
);

function renderEvidence(value: unknown): ReactNode {
  if (value === null || value === undefined) return null;
  if (typeof value === "object") return <pre className="overflow-x-auto font-mono text-2xs leading-relaxed whitespace-pre-wrap text-ink-2">{JSON.stringify(value, null, 2)}</pre>;
  return String(value);
}

function LinkIncidentModal({ eventId, onClose }: { eventId: string; onClose: () => void }) {
  const toast = useToast();
  const client = useQueryClient();
  const [incidentId, setIncidentId] = useState("");
  const incidents = useQuery({ queryKey: ["incidents", "linkable"], queryFn: () => api<Page<Incident>>("/incidents", { params: { page_size: 100, status: ["new", "investigating", "contained"] } }) });
  const link = useMutation({
    mutationFn: () => api(`/incidents/${incidentId}/events`, { method: "POST", body: { event_ids: [eventId] } }),
    onSuccess: () => { toast.show("Event linked to the incident."); void client.invalidateQueries(); onClose(); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  return (
    <Modal title="Link to an existing incident" onClose={onClose} footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" disabled={!incidentId} loading={link.isPending} onClick={() => link.mutate()}>Link event</Button></>}>
      {incidents.data?.items.length === 0 ? <p className="text-sm text-ink-2">There are no open incidents to link to.</p> : (
        <Field label="Open incident">{(id) => (
          <Select id={id} value={incidentId} onChange={(event) => setIncidentId(event.target.value)}>
            <option value="">Select an incident</option>
            {incidents.data?.items.map((incident) => <option key={incident.id} value={incident.id}>{incident.ref}: {incident.title}</option>)}
          </Select>
        )}</Field>
      )}
    </Modal>
  );
}

export function EventInspector({ eventId, onClose, onOpenEvent }: { eventId: string; onClose: () => void; onOpenEvent: (id: string) => void }) {
  const { canWrite } = useAuth();
  const toast = useToast();
  const client = useQueryClient();
  const navigate = useNavigate();
  const [creating, setCreating] = useState(false);
  const [linking, setLinking] = useState(false);
  const query = useQuery({ queryKey: ["event", eventId], queryFn: () => api<EventDetail>(`/events/${eventId}`) });
  const event = query.data;
  const refresh = () => { void client.invalidateQueries({ queryKey: ["event", eventId] }); void client.invalidateQueries({ queryKey: ["events"] }); void client.invalidateQueries({ queryKey: ["dashboard"] }); };
  const setStatus = useMutation({
    mutationFn: (status: string) => api<SecurityEvent>(`/events/${eventId}`, { method: "PATCH", body: { status } }),
    onSuccess: () => { toast.show("Event status updated."); refresh(); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const analyze = useMutation({ mutationFn: () => api(`/events/${eventId}/analyze`, { method: "POST" }), onSuccess: refresh });
  const askAnalyst = useMutation({
    mutationFn: () => api<Conversation>("/ai/conversations", { method: "POST", body: { title: `Investigate ${event?.ref}`, context_type: "event", context_id: eventId } }),
    onSuccess: (conversation) => navigate(`/analyst?conversation=${conversation.id}`),
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });

  const title = event ? (
    <div className="flex flex-wrap items-center gap-2">
      <Mono className="font-medium text-ink">{event.ref}</Mono>
      <SeverityBadge severity={event.severity} />
      {event.is_demo && <DemoTag />}
    </div>
  ) : <Skeleton className="w-40" />;

  return (
    <>
      <Drawer title={title} onClose={onClose}>
        {query.isLoading && <div className="space-y-3 p-4"><Skeleton className="h-16" /><Skeleton className="h-32" /><Skeleton className="h-32" /></div>}
        {query.isError && <ErrorState error={query.error} retry={() => void query.refetch()} />}
        {event && (
          <>
            <div className="border-b border-line px-4 py-3.5">
              <p className="text-sm break-words text-ink">{event.description}</p>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                {canWrite && (
                  <Select aria-label="Investigation status" className="w-40" value={event.status} disabled={setStatus.isPending} onChange={(e) => setStatus.mutate(e.target.value)}>
                    {Object.entries(EVENT_STATUS_LABEL).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
                  </Select>
                )}
                {!canWrite && <StatusBadge status={event.status} />}
                {canWrite && <Button icon={Plus} onClick={() => setCreating(true)}>Create incident</Button>}
                {canWrite && <Button icon={Link2} onClick={() => setLinking(true)}>Link to incident</Button>}
                {canWrite && <Button icon={MessageSquare} loading={askAnalyst.isPending} onClick={() => askAnalyst.mutate()}>Ask analyst</Button>}
              </div>
              {event.incidents.length > 0 && (
                <p className="mt-2.5 text-xs text-ink-2">Linked to {event.incidents.map((incident, index) => <span key={incident.id}>{index > 0 && ", "}<Link to={`/incidents/${incident.id}`} className="text-cyan hover:underline">{incident.ref}</Link></span>)}</p>
              )}
            </div>

            <Block title="Technical details">
              <dl>
                <Row label="Timestamp">{formatDateTime(event.occurred_at)}</Row>
                <Row label="Source">{event.source}</Row>
                <Row label="Classification">{event.category} / <Mono>{event.event_type}</Mono></Row>
                <Row label="Source IP">{event.source_ip && <Mono>{event.source_ip}</Mono>}</Row>
                <Row label="Destination IP">{event.destination_ip && <Mono>{event.destination_ip}</Mono>}</Row>
                <Row label="Account">{event.username && <Mono>{event.username}</Mono>}</Row>
                <Row label="Ingested through">{event.ingest_channel === "demo" ? "Synthetic demo generator" : event.ingest_channel === "upload" ? "Log upload" : "Ingestion API"}</Row>
                <Row label="Analysis">{ANALYSIS_LABEL[event.analysis_status] ?? event.analysis_status}</Row>
              </dl>
              {Object.values(event.evidence).some((value) => value !== null) && (
                <details className="mt-2 rounded-md border border-line-soft bg-[#0c1525]" open>
                  <summary className="cursor-pointer px-2.5 py-1.5 text-xs font-medium text-ink-2">Evidence</summary>
                  <dl className="px-2.5 pb-1">
                    {Object.entries(event.evidence).filter(([, value]) => value !== null && value !== "").map(([key, value]) => <Row key={key} label={humanize(key)}>{renderEvidence(value)}</Row>)}
                  </dl>
                </details>
              )}
            </Block>

            <Block title="Risk assessment">
              <div className="flex items-center gap-3">
                <div className="tabular text-2xl font-semibold" style={{ color: SEVERITY_COLOR[event.risk.level] }}>{event.risk.score}<span className="text-xs font-normal text-ink-3"> / 100</span></div>
                <div className="h-1.5 flex-1 rounded-full bg-raised"><div className="h-full rounded-full" style={{ width: `${event.risk.score}%`, backgroundColor: SEVERITY_COLOR[event.risk.level] }} /></div>
                <SeverityBadge severity={event.risk.level} />
              </div>
              <ul className="mt-2.5 space-y-1">
                {event.risk.factors.map((factor) => <li key={factor.label} className="flex justify-between gap-3 text-xs"><span className="text-ink-2">{factor.label}</span><span className="tabular font-medium text-ink">+{factor.points}</span></li>)}
              </ul>
              <p className="mt-2 text-2xs text-ink-3">{event.risk.method}</p>
            </Block>

            <Block title="AI explanation" action={canWrite && <Button size="sm" icon={event.ai_analysis ? Sparkles : Bot} loading={analyze.isPending} onClick={() => analyze.mutate()}>{event.ai_analysis ? "Run again" : "Explain this event"}</Button>}>
              {analyze.isError && <div className="mb-2"><Notice tone="crit" title="Analysis failed">{errorMessage(analyze.error)} Nothing was saved.</Notice></div>}
              {analyze.isPending && <div className="space-y-2"><Skeleton /><Skeleton className="w-5/6" /><Skeleton className="w-2/3" /></div>}
              {!analyze.isPending && event.ai_analysis ? (
                <div className="space-y-3">
                  <ModeLabel mode={event.ai_analysis.mode} provider={event.ai_analysis.provider} model={event.ai_analysis.model} inputTokens={event.ai_analysis.input_tokens} outputTokens={event.ai_analysis.output_tokens} at={event.ai_analysis.created_at} />
                  <AnalystAnswerView answer={event.ai_analysis.content as unknown as AnalystAnswer} />
                </div>
              ) : !analyze.isPending && <p className="flex items-center gap-2 text-xs text-ink-3"><ShieldQuestion size={14} /> No explanation has been generated for this event.</p>}
            </Block>

            <Block title="Recommended next steps">
              <ol className="list-decimal space-y-1 pl-4 text-xs text-ink-2 marker:text-ink-3">{event.next_steps.map((step) => <li key={step}>{step}</li>)}</ol>
              <p className="mt-2 text-2xs text-ink-3">Standard playbook guidance for this category, not generated by AI.</p>
            </Block>

            <Block title={`Related events (${event.related.length})`}>
              {event.related.length === 0 ? <p className="text-xs text-ink-3">No other events share this address or account.</p> : (
                <ul className="-mx-1">
                  {event.related.map((item) => (
                    <li key={item.id}>
                      <button type="button" onClick={() => onOpenEvent(item.id)} className={cn("group flex w-full items-center gap-2 rounded px-1 py-1.5 text-left hover:bg-raised")}>
                        <span className="size-1.5 shrink-0 rounded-[1px]" style={{ backgroundColor: SEVERITY_COLOR[item.severity] }} title={item.severity} />
                        <Mono className="shrink-0 text-ink-2">{item.ref}</Mono>
                        <span className="min-w-0 flex-1 truncate text-xs">{item.description}</span>
                        <span className="hidden shrink-0 text-2xs text-ink-3 sm:block">{formatDateTime(item.occurred_at)}</span>
                        <ArrowRight size={12} className="text-ink-3 opacity-0 group-hover:opacity-100" />
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </Block>
          </>
        )}
      </Drawer>
      {creating && event && <IncidentForm initial={{ title: event.description.slice(0, 120), severity: event.severity, description: `Created from event ${event.ref}.` }} eventIds={[event.id]} onClose={() => setCreating(false)} onSaved={(incident) => navigate(`/incidents/${incident.id}`)} />}
      {linking && <LinkIncidentModal eventId={eventId} onClose={() => setLinking(false)} />}
    </>
  );
}
