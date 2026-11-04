import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, FileSearch, FlaskConical, MessageSquarePlus, Paperclip, RotateCcw, Send, ShieldAlert, Siren, Trash2, User as UserIcon, X } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { AnalystAnswerView, ModeLabel } from "../components/AIResult";
import { Button, Card, Chip, ConfirmDialog, DemoTag, EmptyState, ErrorState, Field, IconButton, Modal, Notice, Select, Skeleton, Textarea, useToast } from "../components/ui";
import { api, errorMessage } from "../lib/api";
import { useAuth } from "../lib/auth";
import { cn, formatNumber, timeAgo } from "../lib/format";
import type { AIStatus, ChatMessage, Conversation, ConversationDetail, Incident, Page, SecurityEvent, Upload } from "../lib/types";

const SUGGESTIONS = [
  "What does this suspicious login activity indicate?",
  "Explain these firewall logs.",
  "Why was this event classified as high risk?",
  "What should I investigate next?",
  "Which events appear to be related?",
  "Summarise this security incident.",
  "What defensive actions would you recommend?",
];

function ContextPicker({ onSelect, onClose }: { onSelect: (type: string, id: string) => void; onClose: () => void }) {
  const [type, setType] = useState<"event" | "incident" | "upload">("incident");
  const [id, setId] = useState("");
  const events = useQuery({ queryKey: ["events", "context"], queryFn: () => api<Page<SecurityEvent>>("/events", { params: { severity: ["critical", "high"], page_size: 50 } }), enabled: type === "event" });
  const incidents = useQuery({ queryKey: ["incidents", "context"], queryFn: () => api<Page<Incident>>("/incidents", { params: { page_size: 100 } }), enabled: type === "incident" });
  const uploads = useQuery({ queryKey: ["uploads", "context"], queryFn: () => api<Page<Upload>>("/logs/uploads", { params: { status: "completed", page_size: 100 } }), enabled: type === "upload" });
  return (
    <Modal title="Attach investigation context" description="The analyst will use this record and its related data when answering." onClose={onClose} footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" disabled={!id} onClick={() => onSelect(type, id)}>Attach</Button></>}>
      <div className="space-y-3">
        <Field label="Context type">{(fieldId) => <Select id={fieldId} value={type} onChange={(e) => { setType(e.target.value as typeof type); setId(""); }}><option value="incident">Incident</option><option value="event">High-severity event</option><option value="upload">Analysed log file</option></Select>}</Field>
        <Field label="Record">{(fieldId) => (
          <Select id={fieldId} value={id} onChange={(e) => setId(e.target.value)}>
            <option value="">Select a record</option>
            {type === "event" && events.data?.items.map((e) => <option key={e.id} value={e.id}>{e.ref}: {e.description.slice(0, 70)}</option>)}
            {type === "incident" && incidents.data?.items.map((i) => <option key={i.id} value={i.id}>{i.ref}: {i.title}</option>)}
            {type === "upload" && uploads.data?.items.map((u) => <option key={u.id} value={u.id}>{u.filename}</option>)}
          </Select>
        )}</Field>
      </div>
    </Modal>
  );
}

function Message({ message }: { message: ChatMessage }) {
  if (message.role === "user") {
    return (
      <div className="flex justify-end gap-2.5">
        <p className="max-w-[80%] rounded-lg rounded-tr-sm bg-primary/15 px-3 py-2 text-sm break-words whitespace-pre-wrap text-ink">{message.content}</p>
        <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-raised text-ink-2"><UserIcon size={13} /></span>
      </div>
    );
  }
  return (
    <div className="flex gap-2.5">
      <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-cyan/15 text-cyan"><Bot size={13} /></span>
      <div className="min-w-0 flex-1 rounded-lg rounded-tl-sm border border-line-soft bg-[#0c1525] p-3.5">
        <div className="mb-3"><ModeLabel mode={message.mode} provider={message.provider} model={message.model} inputTokens={message.input_tokens} outputTokens={message.output_tokens} at={message.created_at} /></div>
        {message.structured ? <AnalystAnswerView answer={message.structured} /> : <p className="text-sm">{message.content}</p>}
      </div>
    </div>
  );
}

const CONTEXT_ICON: Record<string, typeof Siren> = { event: ShieldAlert, incident: Siren, upload: FileSearch };

function Thread({ conversationId, status }: { conversationId: string; status: AIStatus | undefined }) {
  const { canWrite } = useAuth();
  const toast = useToast();
  const client = useQueryClient();
  const [draft, setDraft] = useState("");
  const [failed, setFailed] = useState<{ question: string; error: string } | null>(null);
  const [picking, setPicking] = useState(false);
  const latest = useRef<HTMLDivElement>(null);
  const query = useQuery({ queryKey: ["conversation", conversationId], queryFn: () => api<ConversationDetail>(`/ai/conversations/${conversationId}`) });
  const send = useMutation({
    mutationFn: (content: string) => api<ChatMessage>(`/ai/conversations/${conversationId}/messages`, { method: "POST", body: { content } }),
    onMutate: () => setFailed(null),
    onSuccess: () => { void client.invalidateQueries({ queryKey: ["conversation", conversationId] }); void client.invalidateQueries({ queryKey: ["conversations"] }); void client.invalidateQueries({ queryKey: ["ai-status"] }); },
    onError: (error, question) => { setFailed({ question, error: errorMessage(error) }); void client.invalidateQueries({ queryKey: ["conversation", conversationId] }); void client.invalidateQueries({ queryKey: ["ai-status"] }); },
  });
  const attach = useMutation({
    mutationFn: ({ type, id }: { type: string; id: string }) => api(`/ai/conversations/${conversationId}`, { method: "PATCH", body: { context_type: type, context_id: id } }),
    onSuccess: () => { setPicking(false); toast.show("Context attached."); void client.invalidateQueries({ queryKey: ["conversation", conversationId] }); void client.invalidateQueries({ queryKey: ["conversations"] }); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const messages = query.data?.messages ?? [];
  // Show the start of the newest message, so a long answer is read from its summary down.
  useEffect(() => { latest.current?.scrollIntoView({ block: "start" }); }, [messages.length, send.isPending]);
  const ask = (text: string) => { const question = text.trim(); if (!question || send.isPending) return; setDraft(""); send.mutate(question); };
  const submit = (event: FormEvent) => { event.preventDefault(); ask(draft); };
  const onKey = (event: KeyboardEvent<HTMLTextAreaElement>) => { if (event.key === "Enter" && !event.shiftKey) { event.preventDefault(); ask(draft); } };
  const conversation = query.data;
  const ContextIcon = conversation?.context_type ? CONTEXT_ICON[conversation.context_type] : Paperclip;
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center gap-2 border-b border-line-soft px-4 py-2.5">
        <h2 className="min-w-0 flex-1 truncate text-sm font-semibold">{conversation?.title ?? " "}</h2>
        {conversation?.context_label ? <Chip tone="info"><ContextIcon size={11} /><span className="max-w-64 truncate">{conversation.context_label}</span></Chip> : <span className="text-xs text-ink-3">No context attached</span>}
        {canWrite && <Button size="sm" icon={Paperclip} onClick={() => setPicking(true)}>{conversation?.context_label ? "Change context" : "Attach context"}</Button>}
      </div>
      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-4" aria-live="polite">
        {query.isLoading && <div className="space-y-3"><Skeleton className="h-12" /><Skeleton className="h-40" /></div>}
        {query.isError && <ErrorState error={query.error} retry={() => void query.refetch()} />}
        {!query.isLoading && messages.length === 0 && !send.isPending && (
          <div className="mx-auto max-w-xl py-4">
            <p className="text-center text-sm text-ink-2">Ask about your events, incidents or uploaded logs. Answers cite your records and say what they cannot confirm.</p>
            <div className="mt-3 flex flex-wrap justify-center gap-1.5">
              {SUGGESTIONS.map((suggestion) => <button key={suggestion} type="button" disabled={!canWrite} onClick={() => ask(suggestion)} className="rounded-md border border-line bg-raised px-2.5 py-1 text-xs text-ink-2 hover:border-cyan/40 hover:text-ink">{suggestion}</button>)}
            </div>
          </div>
        )}
        {messages.map((message, index) => <div key={message.id} ref={index === messages.length - 1 ? latest : undefined} className="scroll-mt-3"><Message message={message} /></div>)}
        {send.isPending && (
          <>
            {messages[messages.length - 1]?.content !== send.variables && <Message message={{ id: "pending", role: "user", content: send.variables ?? "", structured: null, mode: null, provider: null, model: null, input_tokens: null, output_tokens: null, created_at: "" }} />}
            <div ref={latest} className="flex gap-2.5 scroll-mt-3" role="status" aria-label="The analyst is working">
              <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-cyan/15 text-cyan"><Bot size={13} /></span>
              <div className="flex-1 space-y-2 rounded-lg border border-line-soft bg-[#0c1525] p-3.5"><Skeleton className="w-3/4" /><Skeleton className="w-full" /><Skeleton className="w-1/2" /></div>
            </div>
          </>
        )}
        {failed && (
          <Notice tone="crit" title="No analysis was produced" action={<Button size="sm" icon={RotateCcw} onClick={() => send.mutate(failed.question)}>Retry</Button>}>{failed.error}</Notice>
        )}
      </div>
      <form onSubmit={submit} className="border-t border-line-soft p-3">
        <div className="flex items-end gap-2">
          <Textarea aria-label="Your question" rows={2} className="resize-none" disabled={!canWrite} placeholder={canWrite ? "Ask a question. Mention an event ID, incident ID or IP address to include it." : "Your role has read-only access."} value={draft} onChange={(e) => setDraft(e.target.value)} onKeyDown={onKey} maxLength={8000} />
          <Button type="submit" variant="primary" icon={Send} disabled={!draft.trim() || !canWrite} loading={send.isPending} aria-label="Send">Send</Button>
        </div>
        <p className="mt-1.5 text-2xs text-ink-3">
          {status?.mode === "live" ? `Your question and the relevant workspace records are sent to ${status.provider}.` : "Demonstration mode: answers come from fixed rules, and nothing leaves this server."} Verify findings before acting on them.
        </p>
      </form>
      {picking && <ContextPicker onClose={() => setPicking(false)} onSelect={(type, id) => attach.mutate({ type, id })} />}
    </div>
  );
}

export default function Analyst() {
  const { canWrite, isAdmin } = useAuth();
  const toast = useToast();
  const client = useQueryClient();
  const [params, setParams] = useSearchParams();
  const [removing, setRemoving] = useState<Conversation | null>(null);
  const status = useQuery({ queryKey: ["ai-status"], queryFn: () => api<AIStatus>("/ai/status") });
  const conversations = useQuery({ queryKey: ["conversations"], queryFn: () => api<Conversation[]>("/ai/conversations") });
  const selected = params.get("conversation");
  const select = (id: string | null) => setParams(id ? { conversation: id } : {});
  useEffect(() => {
    if (!selected && conversations.data?.length && window.innerWidth >= 1024) select(conversations.data[0].id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [conversations.data, selected]);
  const create = useMutation({
    mutationFn: () => api<Conversation>("/ai/conversations", { method: "POST", body: {} }),
    onSuccess: (conversation) => { void client.invalidateQueries({ queryKey: ["conversations"] }); select(conversation.id); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`/ai/conversations/${id}`, { method: "DELETE" }),
    onSuccess: (_, id) => { toast.show("Conversation deleted."); setRemoving(null); if (selected === id) select(null); void client.invalidateQueries({ queryKey: ["conversations"] }); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  return (
    <div className="space-y-3">
      {status.data?.mode === "demo" && (
        <Notice tone="warn" title="Demonstration mode: no AI model is connected" action={isAdmin ? <Link to="/integrations" className="text-xs font-medium whitespace-nowrap text-cyan hover:underline">Configure a provider</Link> : undefined}>
          Answers are generated by fixed rules from your workspace records. They are not AI analysis. Add an Anthropic, OpenAI or Gemini API key to enable real analysis.
        </Notice>
      )}
      {status.data?.mode === "live" && status.data.state === "degraded" && <Notice tone="warn" title="The AI provider had a problem">The last call to {status.data.provider} failed ({status.data.last_call?.kind}). You can try again.</Notice>}
      <div className="grid h-[calc(100vh-150px)] min-h-[520px] gap-3 lg:grid-cols-[260px_1fr]">
        <Card className={cn("flex min-h-0 flex-col", selected && "hidden lg:flex")} bodyClass="min-h-0 flex-1 overflow-y-auto" title="Investigations" actions={canWrite && <IconButton label="New investigation" icon={MessageSquarePlus} className="size-7" onClick={() => create.mutate()} />}>
          {conversations.isLoading && <div className="space-y-2 p-3"><Skeleton /><Skeleton /><Skeleton /></div>}
          {conversations.isError && <ErrorState compact error={conversations.error} retry={() => void conversations.refetch()} />}
          {conversations.data?.length === 0 && <p className="p-4 text-center text-xs text-ink-3">No investigations yet.</p>}
          <ul>
            {conversations.data?.map((conversation) => (
              <li key={conversation.id} className={cn("group flex items-center border-b border-line-soft last:border-0", selected === conversation.id ? "bg-primary/10" : "hover:bg-raised/50")}>
                <button type="button" onClick={() => select(conversation.id)} aria-current={selected === conversation.id} className="min-w-0 flex-1 px-3 py-2 text-left">
                  <span className="block truncate text-xs font-medium">{conversation.title}</span>
                  <span className="block truncate text-2xs text-ink-3">{conversation.context_label ?? "General"} · {timeAgo(conversation.updated_at)}</span>
                </button>
                {canWrite && <IconButton label={`Delete ${conversation.title}`} icon={Trash2} className="mr-1 size-6 opacity-0 group-focus-within:opacity-100 group-hover:opacity-100" onClick={() => setRemoving(conversation)} />}
              </li>
            ))}
          </ul>
          {status.data && (
            <div className="sticky bottom-0 border-t border-line-soft bg-card p-3 text-2xs text-ink-3">
              {status.data.mode === "live" ? <>
                <p className="flex items-center gap-1.5 font-medium text-ink-2"><Bot size={12} className="text-cyan" />{status.data.provider} · {status.data.model}</p>
                <p className="tabular mt-0.5">{formatNumber(status.data.usage.input_tokens + status.data.usage.output_tokens)} tokens across {status.data.usage.live_responses} responses</p>
              </> : <p className="flex items-center gap-1.5"><FlaskConical size={12} className="text-warn" />Rule template, 0 tokens used <DemoTag /></p>}
            </div>
          )}
        </Card>
        <Card className={cn("flex min-h-0 flex-col", !selected && "hidden lg:flex")} bodyClass="flex min-h-0 flex-1 flex-col">
          {selected ? (
            <>
              <div className="border-b border-line-soft p-1.5 lg:hidden"><Button size="sm" variant="ghost" icon={X} onClick={() => select(null)}>Close investigation</Button></div>
              <Thread key={selected} conversationId={selected} status={status.data} />
            </>
          ) : (
            <div className="flex flex-1 items-center justify-center">
              <EmptyState icon={Bot} title="Start an investigation" action={canWrite ? <Button variant="primary" icon={MessageSquarePlus} loading={create.isPending} onClick={() => create.mutate()}>New investigation</Button> : undefined}>
                Ask about security events, incidents or uploaded logs. Attach a record to focus the answer on it.
              </EmptyState>
            </div>
          )}
        </Card>
      </div>
      {removing && <ConfirmDialog title="Delete this investigation?" loading={remove.isPending} onCancel={() => setRemoving(null)} onConfirm={() => remove.mutate(removing.id)}>"{removing.title}" and its messages will be permanently removed.</ConfirmDialog>}
    </div>
  );
}
