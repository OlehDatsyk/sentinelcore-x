import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, Check, CheckCircle2, CircleDashed, Copy, KeyRound, PlugZap, Radar, RotateCw, ShieldOff, Webhook, XCircle } from "lucide-react";
import { useState } from "react";
import { Button, Card, Chip, ConfirmDialog, ErrorState, Field, Input, Modal, Mono, Notice, PageHeader, Skeleton, Switch, useToast } from "../components/ui";
import { api, errorMessage } from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatFull } from "../lib/format";
import type { IntegrationList, IntegrationView } from "../lib/types";

function ProviderCard({ item }: { item: IntegrationView }) {
  const { isAdmin } = useAuth();
  const toast = useToast();
  const client = useQueryClient();
  const [key, setKey] = useState("");
  const [model, setModel] = useState(item.model ?? "");
  const [confirmClear, setConfirmClear] = useState(false);
  const refresh = () => { void client.invalidateQueries({ queryKey: ["integrations"] }); void client.invalidateQueries({ queryKey: ["ai-status"] }); void client.invalidateQueries({ queryKey: ["intel", "status"] }); void client.invalidateQueries({ queryKey: ["health"] }); };
  const update = useMutation({
    mutationFn: (body: Record<string, unknown>) => api<IntegrationView>(`/integrations/${item.provider}`, { method: "PUT", body }),
    onSuccess: () => { setKey(""); setConfirmClear(false); toast.show(`${item.name} updated.`); refresh(); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const test = useMutation({
    mutationFn: () => api<IntegrationView>(`/integrations/${item.provider}/test`, { method: "POST" }),
    onSuccess: (result) => { toast.show(result.last_test_message ?? "Test complete.", result.last_test_ok ? "ok" : "crit"); refresh(); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const Icon = item.kind === "ai" ? Bot : Radar;
  return (
    <Card>
      <div className="flex items-start gap-3">
        <div className="flex size-9 shrink-0 items-center justify-center rounded-md border border-line bg-raised text-cyan"><Icon size={17} /></div>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-semibold">{item.name}</h3>
            {item.configured ? <Chip tone="ok"><CheckCircle2 size={11} /> Configured</Chip> : !item.enabled ? <Chip><ShieldOff size={11} /> Disabled</Chip> : <Chip><CircleDashed size={11} /> Not configured</Chip>}
          </div>
          <p className="mt-0.5 text-xs text-ink-2">{item.description}</p>
        </div>
        {isAdmin && <Switch label={`Enable ${item.name}`} checked={item.enabled} disabled={update.isPending} onChange={(enabled) => update.mutate({ enabled })} />}
      </div>
      <dl className="mt-3 grid gap-x-4 gap-y-1 border-t border-line-soft pt-2.5 text-xs sm:grid-cols-2">
        <div className="flex justify-between gap-2"><dt className="text-ink-3">Key source</dt><dd>{item.key_source === "workspace" ? <>Workspace, encrypted <Mono className="text-ink-2">{item.key_hint}</Mono></> : item.key_source === "environment" ? "Server environment" : "None"}</dd></div>
        {item.kind === "ai" && !isAdmin && <div className="flex justify-between gap-2"><dt className="text-ink-3">Model</dt><dd><Mono>{item.model}</Mono></dd></div>}
        {item.last_tested_at && <div className="flex justify-between gap-2 sm:col-span-2"><dt className="text-ink-3">Last test</dt><dd className="flex items-center gap-1 truncate" title={item.last_test_message ?? ""}>{item.last_test_ok ? <CheckCircle2 size={12} className="text-ok" /> : <XCircle size={12} className="text-crit" />}<span className="truncate">{item.last_test_message}</span><span className="whitespace-nowrap text-ink-3">{formatFull(item.last_tested_at)}</span></dd></div>}
      </dl>
      {isAdmin ? (
        <form className="mt-3 space-y-2" onSubmit={(event) => { event.preventDefault(); update.mutate({ api_key: key || undefined, model: item.kind === "ai" ? model : undefined }); }}>
          <div className="grid gap-2 sm:grid-cols-2">
            <Field label={item.key_source === "workspace" ? "Replace API key" : "API key"}>{(id) => <Input id={id} type="password" autoComplete="off" placeholder="Stored encrypted" minLength={8} value={key} onChange={(e) => setKey(e.target.value)} />}</Field>
            {item.kind === "ai" && <Field label="Model">{(id) => <Input id={id} className="font-mono" value={model} onChange={(e) => setModel(e.target.value)} />}</Field>}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="submit" size="sm" variant="primary" icon={KeyRound} loading={update.isPending} disabled={!key && (item.kind !== "ai" || model === (item.model ?? ""))}>Save</Button>
            <Button size="sm" icon={PlugZap} loading={test.isPending} disabled={!item.configured} onClick={() => test.mutate()}>Test connection</Button>
            {item.key_source === "workspace" && <Button size="sm" variant="ghost" onClick={() => setConfirmClear(true)}>Remove key</Button>}
          </div>
        </form>
      ) : <p className="mt-3 text-xs text-ink-3">An administrator can change this integration.</p>}
      {confirmClear && <ConfirmDialog title={`Remove the ${item.name} key?`} confirmLabel="Remove key" loading={update.isPending} onCancel={() => setConfirmClear(false)} onConfirm={() => update.mutate({ clear_key: true })}>Features using this provider will stop unless a key is set in the server environment.</ConfirmDialog>}
    </Card>
  );
}

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return <Button size="sm" icon={copied ? Check : Copy} onClick={() => { void navigator.clipboard.writeText(text).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1800); }); }}>{copied ? "Copied" : "Copy"}</Button>;
}

function IngestCard({ ingest }: { ingest: IntegrationList["ingest"] }) {
  const { isAdmin } = useAuth();
  const toast = useToast();
  const client = useQueryClient();
  const [token, setToken] = useState<string | null>(null);
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  const rotate = useMutation({
    mutationFn: () => api<{ token: string }>("/integrations/ingest/token", { method: "POST" }),
    onSuccess: (result) => { setToken(result.token); void client.invalidateQueries({ queryKey: ["integrations"] }); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const revoke = useMutation({
    mutationFn: () => api("/integrations/ingest/token", { method: "DELETE" }),
    onSuccess: () => { toast.show("Ingestion token revoked."); setConfirmRevoke(false); void client.invalidateQueries({ queryKey: ["integrations"] }); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const origin = window.location.origin;
  const example = `curl -X POST ${origin}${ingest.endpoint} \\\n  -H "X-API-Key: ${token ?? "YOUR_TOKEN"}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"events":[{"source":"my-firewall","category":"Network","event_type":"network.denied","severity":"low","description":"Denied TCP/22","source_ip":"198.51.100.7"}]}'`;
  return (
    <Card>
      <div className="flex items-start gap-3">
        <div className="flex size-9 shrink-0 items-center justify-center rounded-md border border-line bg-raised text-cyan"><Webhook size={17} /></div>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2"><h3 className="text-sm font-semibold">Event ingestion API</h3>{ingest.enabled ? <Chip tone="ok"><CheckCircle2 size={11} /> Active <Mono>{ingest.key_hint}</Mono></Chip> : <Chip><CircleDashed size={11} /> No token</Chip>}</div>
          <p className="mt-0.5 text-xs text-ink-2">Send events from your own tools. They appear in the live feed, marked as real data. Up to 500 events per request.</p>
        </div>
      </div>
      <pre className="mt-3 overflow-x-auto rounded-md border border-line-soft bg-[#0c1525] p-2.5 font-mono text-2xs leading-relaxed text-ink-2">{example}</pre>
      {isAdmin && (
        <div className="mt-3 flex flex-wrap gap-2">
          <Button size="sm" variant="primary" icon={RotateCw} loading={rotate.isPending} onClick={() => rotate.mutate()}>{ingest.enabled ? "Rotate token" : "Create token"}</Button>
          {ingest.enabled && <Button size="sm" variant="danger" onClick={() => setConfirmRevoke(true)}>Revoke</Button>}
        </div>
      )}
      {token && (
        <Modal title="Your ingestion token" onClose={() => setToken(null)} footer={<Button variant="primary" onClick={() => setToken(null)}>I have saved it</Button>}>
          <Notice tone="warn">This is the only time the token is shown. Only a hash is stored, so it cannot be recovered.</Notice>
          <div className="mt-3 flex items-center gap-2"><code className="min-w-0 flex-1 rounded-md border border-line bg-[#0c1525] px-2.5 py-1.5 font-mono text-xs break-all">{token}</code><CopyButton text={token} /></div>
        </Modal>
      )}
      {confirmRevoke && <ConfirmDialog title="Revoke the ingestion token?" confirmLabel="Revoke" loading={revoke.isPending} onCancel={() => setConfirmRevoke(false)} onConfirm={() => revoke.mutate()}>Any system using this token will immediately stop being able to send events.</ConfirmDialog>}
    </Card>
  );
}

export default function Integrations() {
  const query = useQuery({ queryKey: ["integrations"], queryFn: () => api<IntegrationList>("/integrations") });
  return (
    <>
      <PageHeader description="Connect AI and threat intelligence providers. Everything still works without keys, in a clearly labelled demonstration mode. Keys stay on the server and are never sent back to the browser." />
      {query.isLoading && <div className="grid gap-3 lg:grid-cols-2" role="status" aria-label="Loading">{Array.from({ length: 4 }, (_, i) => <Skeleton key={i} className="h-52 rounded-lg" />)}</div>}
      {query.isError && <Card><ErrorState error={query.error} retry={() => void query.refetch()} /></Card>}
      {query.data && (
        <div className="space-y-5">
          <section><h2 className="mb-2 text-xs font-semibold tracking-wide text-ink-2 uppercase">AI providers</h2><div className="grid gap-3 lg:grid-cols-2 2xl:grid-cols-3">{query.data.providers.filter((p) => p.kind === "ai").map((item) => <ProviderCard key={item.provider} item={item} />)}</div></section>
          <section><h2 className="mb-2 text-xs font-semibold tracking-wide text-ink-2 uppercase">Threat intelligence</h2><div className="grid gap-3 lg:grid-cols-2">{query.data.providers.filter((p) => p.kind === "intel").map((item) => <ProviderCard key={item.provider} item={item} />)}</div></section>
          <section><h2 className="mb-2 text-xs font-semibold tracking-wide text-ink-2 uppercase">Data sources</h2><IngestCard ingest={query.data.ingest} /></section>
        </div>
      )}
    </>
  );
}
