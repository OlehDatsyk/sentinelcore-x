import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Bot, ChevronDown, Download, FileText, Loader2, MessageSquare, ShieldCheck, Sparkles, Trash2 } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ModeLabel } from "../components/AIResult";
import { SeverityBars, TimelineChart } from "../components/charts";
import { Button, Card, Chip, ConfirmDialog, DemoTag, EmptyState, ErrorState, Mono, Notice, SeverityBadge, Skeleton, StatusBadge, useToast } from "../components/ui";
import { api, downloadUrl, errorMessage } from "../lib/api";
import { useAuth } from "../lib/auth";
import { cn, formatBytes, formatDateTime, formatFull, formatNumber } from "../lib/format";
import type { Conversation, Finding, ReportDetail, UploadDetail } from "../lib/types";

const CLASS_LABEL = { confirmed_observation: { label: "Confirmed observation", tone: "info" as const }, suspicious_indicator: { label: "Suspicious indicator", tone: "warn" as const } };

const Stat = ({ label, value, tone }: { label: string; value: string; tone?: string }) => (
  <div className="rounded-lg border border-line bg-card p-3"><p className="text-xs text-ink-2">{label}</p><p className={cn("tabular mt-1 text-xl font-semibold", tone)}>{value}</p></div>
);

function FindingRow({ finding }: { finding: Finding }) {
  const [open, setOpen] = useState(false);
  const label = CLASS_LABEL[finding.classification];
  return (
    <li className="border-b border-line-soft last:border-0">
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="flex w-full flex-wrap items-center gap-2 px-4 py-2.5 text-left hover:bg-raised/40">
        <SeverityBadge severity={finding.severity} />
        <span className="min-w-0 flex-1 basis-56 text-sm font-medium">{finding.title}</span>
        <Chip tone={label.tone}>{label.label}</Chip>
        <span className="tabular text-xs text-ink-3">{formatNumber(finding.count)} {finding.count === 1 ? "record" : "records"}</span>
        <ChevronDown size={14} className={cn("text-ink-3 transition-transform", open && "rotate-180")} />
      </button>
      {open && (
        <div className="space-y-2.5 bg-[#0c1525] px-4 py-3 text-xs">
          <p className="text-ink">{finding.description}</p>
          <div><p className="font-medium text-ink-2">Possible explanation</p><p className="text-ink-3">{finding.possible_explanation}</p></div>
          <div><p className="font-medium text-ink-2">Recommended action</p><p className="text-ink-3">{finding.recommendation}</p></div>
          {finding.first_seen && <p className="text-ink-3">Seen {formatDateTime(finding.first_seen)} to {finding.last_seen ? formatDateTime(finding.last_seen) : "unknown"}</p>}
          {!!finding.usernames?.length && <p className="text-ink-3">Accounts: <Mono className="text-ink-2">{finding.usernames.join(", ")}</Mono></p>}
          {finding.samples.length > 0 && (
            <div>
              <p className="mb-1 font-medium text-ink-2">Evidence from the file</p>
              <div className="space-y-px overflow-x-auto rounded border border-line-soft bg-bg p-2 font-mono text-2xs">
                {finding.samples.map((sample) => <p key={sample.line} className="whitespace-pre"><span className="mr-2 text-ink-3 select-none">L{sample.line}</span>{sample.text}</p>)}
              </div>
            </div>
          )}
        </div>
      )}
    </li>
  );
}

const AIList = ({ title, items, note }: { title: string; items: unknown; note?: string }) => {
  const rows = Array.isArray(items) ? (items as string[]) : [];
  if (!rows.length) return null;
  return (
    <div>
      <h4 className="text-xs font-semibold text-ink">{title}</h4>
      {note && <p className="text-2xs text-ink-3">{note}</p>}
      <ul className="mt-1 list-disc space-y-0.5 pl-4 text-xs leading-relaxed text-ink-2 marker:text-ink-3">{rows.map((item, index) => <li key={index}>{item}</li>)}</ul>
    </div>
  );
};

function AIPanel({ upload }: { upload: UploadDetail }) {
  const { canWrite } = useAuth();
  const client = useQueryClient();
  const analyze = useMutation({ mutationFn: () => api(`/logs/uploads/${upload.id}/analyze`, { method: "POST" }), onSuccess: () => void client.invalidateQueries({ queryKey: ["upload", upload.id] }) });
  const result = upload.ai_analysis;
  const content = (result?.content ?? {}) as Record<string, unknown>;
  return (
    <Card title="AI analysis summary" actions={canWrite && <Button size="sm" icon={result ? Sparkles : Bot} loading={analyze.isPending} onClick={() => analyze.mutate()}>{result ? "Run again" : "Run analysis"}</Button>}>
      {analyze.isError && <div className="mb-3"><Notice tone="crit" title="AI analysis failed">{errorMessage(analyze.error)} The parsed results above are unaffected.</Notice></div>}
      {analyze.isPending && <div className="flex items-center gap-2 py-3 text-sm text-ink-2" role="status"><Loader2 size={15} className="animate-spin text-cyan" /> Analysing findings</div>}
      {!analyze.isPending && !result && <EmptyState icon={Bot} title="No AI analysis yet">Run an analysis to summarise the findings and suggest investigation priorities. Only aggregates and samples are sent to the provider.</EmptyState>}
      {!analyze.isPending && result && (
        <div className="space-y-3.5">
          <ModeLabel mode={result.mode} provider={result.provider} model={result.model} inputTokens={result.input_tokens} outputTokens={result.output_tokens} at={result.created_at} />
          <p className="text-sm leading-relaxed text-ink">{String(content.summary ?? "")}</p>
          <div className="grid gap-4 lg:grid-cols-2">
            <AIList title="Confirmed observations" note="Directly present in the file." items={content.confirmed_observations} />
            <AIList title="Suspicious indicators" note="Worth investigating. Not proof of an attack." items={content.suspicious_indicators} />
            <AIList title="Possible explanations" note="Benign or malicious readings that fit." items={content.possible_explanations} />
            <AIList title="Unverified hypotheses" note="The data cannot currently confirm these." items={content.unverified_hypotheses} />
            <AIList title="Investigation priorities" items={content.investigation_priorities} />
            <AIList title="Recommended actions" items={content.mitigation_steps} />
          </div>
          {content.authentication_activity ? <p className="text-xs text-ink-2"><span className="font-semibold text-ink">Authentication activity: </span>{String(content.authentication_activity)}</p> : null}
          <p className="border-t border-line-soft pt-2 text-xs text-ink-3"><span className="font-medium text-ink-2">Limitations ({String(content.confidence)} confidence): </span>{String(content.limitations ?? "")}</p>
        </div>
      )}
    </Card>
  );
}

function ExportLink({ href, children }: { href: string; children: ReactNode }) {
  return <a href={href} className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-raised px-3 text-sm font-medium hover:bg-[#1b2a40]"><Download size={14} />{children}</a>;
}

export default function LogDetail() {
  const { id = "" } = useParams();
  const { canWrite } = useAuth();
  const toast = useToast();
  const navigate = useNavigate();
  const client = useQueryClient();
  const [confirming, setConfirming] = useState(false);
  const query = useQuery({
    queryKey: ["upload", id], queryFn: () => api<UploadDetail>(`/logs/uploads/${id}`),
    refetchInterval: (state) => state.state.data && ["queued", "processing"].includes(state.state.data.status) ? 1200 : false,
  });
  const remove = useMutation({
    mutationFn: () => api(`/logs/uploads/${id}`, { method: "DELETE" }),
    onSuccess: () => { toast.show("Log analysis deleted."); void client.invalidateQueries(); navigate("/logs"); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const report = useMutation({
    mutationFn: () => api<ReportDetail>("/reports", { method: "POST", body: { report_type: "log_analysis", upload_id: id } }),
    onSuccess: (created) => navigate(`/reports/${created.id}`),
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const ask = useMutation({
    mutationFn: () => api<Conversation>("/ai/conversations", { method: "POST", body: { title: `Investigate ${query.data?.filename}`.slice(0, 150), context_type: "upload", context_id: id } }),
    onSuccess: (conversation) => navigate(`/analyst?conversation=${conversation.id}`),
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const back = <Link to="/logs" className="mb-3 inline-flex items-center gap-1 text-xs text-ink-2 hover:text-ink"><ArrowLeft size={13} /> Log Analysis</Link>;
  if (query.isLoading) return <div className="space-y-3" role="status" aria-label="Loading">{back}<Skeleton className="h-16" /><Skeleton className="h-64" /></div>;
  if (query.isError) return <>{back}<Card><ErrorState error={query.error} retry={() => void query.refetch()} /></Card></>;
  const upload = query.data!;
  const result = upload.result;
  return (
    <div className="space-y-3">
      <div>
        {back}
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h2 className="flex flex-wrap items-center gap-2 text-base font-semibold break-all">{upload.filename}{upload.is_demo && <DemoTag label="Demo data" />}</h2>
            <p className="mt-1 flex flex-wrap items-center gap-x-2 text-xs text-ink-3"><StatusBadge status={upload.status} /> <span>{formatBytes(upload.size_bytes)}</span>{upload.detected_format && <span>Format: {upload.detected_format}</span>}<span title={upload.sha256}>SHA-256 <Mono>{upload.sha256.slice(0, 12)}...</Mono></span></p>
          </div>
          <div className="flex flex-wrap gap-2">
            {result && <ExportLink href={downloadUrl(`/logs/uploads/${id}/export`, { format: "csv" })}>CSV</ExportLink>}
            {result && <ExportLink href={downloadUrl(`/logs/uploads/${id}/export`, { format: "json" })}>JSON</ExportLink>}
            {result && canWrite && <Button icon={FileText} loading={report.isPending} onClick={() => report.mutate()}>Create report</Button>}
            {result && canWrite && <Button icon={MessageSquare} loading={ask.isPending} onClick={() => ask.mutate()}>Ask analyst</Button>}
            {canWrite && <Button variant="danger" icon={Trash2} onClick={() => setConfirming(true)}>Delete</Button>}
          </div>
        </div>
      </div>
      {["queued", "processing"].includes(upload.status) && (
        <Card><div role="status" className="py-4 text-center"><Loader2 size={20} className="mx-auto mb-2 animate-spin text-cyan" /><p className="text-sm">Processing this file ({upload.progress}%)</p><div className="mx-auto mt-2 h-1.5 max-w-xs rounded-full bg-raised"><div className="h-full rounded-full bg-cyan transition-all" style={{ width: `${upload.progress}%` }} /></div></div></Card>
      )}
      {upload.status === "failed" && <Notice tone="crit" title="This file could not be analysed">{upload.error_message}</Notice>}
      {result && (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
            <Stat label="Records processed" value={formatNumber(result.total_records)} />
            <Stat label="Parsed" value={formatNumber(result.parsed_records)} />
            <Stat label="Suspicious records" value={formatNumber(result.suspicious_records)} tone={result.suspicious_records ? "text-sev-high" : ""} />
            <Stat label="Authentication failures" value={formatNumber(result.auth_failures)} />
            <Stat label="IP addresses" value={result.top_ips.length >= 50 ? "50+" : formatNumber(result.top_ips.length)} />
          </div>
          {result.unparsed_records > 0 && <Notice tone="warn">{formatNumber(result.unparsed_records)} of {formatNumber(result.total_records)} records could not be parsed and were not analysed.</Notice>}
          <div className="grid gap-3 xl:grid-cols-3">
            <Card className="xl:col-span-2" title="Timeline" subtitle={result.first_event_at && result.last_event_at ? `${formatFull(result.first_event_at)} to ${formatFull(result.last_event_at)}` : undefined} actions={<span className="flex gap-3 text-xs text-ink-2"><span className="flex items-center gap-1.5"><i className="size-2 rounded-[2px] bg-sev-high" />Flagged</span><span className="flex items-center gap-1.5"><i className="size-2 rounded-[2px] bg-primary/45" />Other</span></span>}>
              {result.timeline.length ? <TimelineChart points={result.timeline} /> : <EmptyState title="No usable timestamps">This file's records have no timestamps that could be read.</EmptyState>}
            </Card>
            <Card title="Severity distribution"><SeverityBars counts={result.severity_distribution} /></Card>
          </div>
          <Card title="Important findings" subtitle="From threshold-based detection rules. Expand one to see its evidence." bodyClass="">
            {result.findings.length === 0 ? <EmptyState icon={ShieldCheck} title="No detection rule matched">That does not prove the activity is benign, only that it did not cross these rules' thresholds.</EmptyState> : <ul>{result.findings.map((finding) => <FindingRow key={finding.id} finding={finding} />)}</ul>}
          </Card>
          <AIPanel upload={upload} />
          <div className="grid gap-3 xl:grid-cols-3">
            <Card className="xl:col-span-2" title="Identified IP addresses" bodyClass="">
              {result.top_ips.length === 0 ? <EmptyState title="No IP addresses found" /> : (
                <div className="max-h-96 overflow-auto">
                  <table className="w-full min-w-[480px] text-left text-xs">
                    <thead className="sticky top-0 bg-card"><tr className="border-b border-line text-2xs tracking-wide text-ink-3 uppercase">{["Address", "Records", "Auth failures", "Flagged", ""].map((label) => <th key={label} scope="col" className="px-3 py-2 font-medium first:pl-4">{label}</th>)}</tr></thead>
                    <tbody>
                      {result.top_ips.map((ip) => (
                        <tr key={ip.ip} className="border-b border-line-soft last:border-0">
                          <td className="py-1.5 pr-3 pl-4"><Mono>{ip.ip}</Mono> {ip.internal && <Chip>Internal</Chip>}</td>
                          <td className="tabular px-3 py-1.5">{formatNumber(ip.records)}</td>
                          <td className="tabular px-3 py-1.5">{formatNumber(ip.auth_failures)}</td>
                          <td className={cn("tabular px-3 py-1.5", ip.suspicious > 0 && "font-semibold text-sev-high")}>{formatNumber(ip.suspicious)}</td>
                          <td className="px-3 py-1.5 pr-4 text-right"><Link to={`/intel?value=${encodeURIComponent(ip.ip)}`} className="text-cyan hover:underline">Investigate</Link></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>
            <div className="space-y-3">
              <Card title="Repeated events">
                {result.repeated_events.length === 0 ? <p className="text-xs text-ink-3">No message repeated 10 or more times.</p> : (
                  <ul className="space-y-2">{result.repeated_events.slice(0, 6).map((item) => <li key={item.template} className="text-xs"><span className="tabular font-semibold">{formatNumber(item.count)}x</span> <Mono className="break-all text-ink-2">{item.template}</Mono></li>)}</ul>
                )}
              </Card>
              <Card title="Fields identified">
                {result.fields_detected.length === 0 ? <p className="text-xs text-ink-3">This format has no named fields.</p> : <div className="flex flex-wrap gap-1">{result.fields_detected.map((field) => <Chip key={field}>{field}</Chip>)}</div>}
              </Card>
            </div>
          </div>
        </>
      )}
      {confirming && <ConfirmDialog title="Delete this log analysis?" loading={remove.isPending} onCancel={() => setConfirming(false)} onConfirm={() => remove.mutate()}>The analysis and the {result ? "security events created from it" : "upload record"} will be permanently removed.</ConfirmDialog>}
    </div>
  );
}
