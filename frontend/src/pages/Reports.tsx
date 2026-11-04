import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, FileChartColumn, FilePlus2, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Button, Card, ConfirmDialog, DemoTag, EmptyState, ErrorState, Field, IconButton, Input, Notice, PageHeader, Pagination, SearchInput, Select, TableSkeleton, useToast } from "../components/ui";
import { api, downloadUrl, errorMessage } from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatFull, REPORT_LABEL } from "../lib/format";
import type { Incident, Page, ReportDetail, ReportSummary, Upload } from "../lib/types";

const DESCRIPTIONS: Record<string, string> = {
  security_overview: "Event volumes, severity, active incidents and priorities, for management.",
  threat_analysis: "External sources, indicators and reputation data.",
  log_analysis: "Findings and evidence from one analysed log file.",
  incident_investigation: "Full account of one incident, with its notes and timeline.",
  activity_summary: "Volumes, triage progress and platform activity over a period.",
};

function Generator() {
  const toast = useToast();
  const navigate = useNavigate();
  const client = useQueryClient();
  const [type, setType] = useState("security_overview");
  const [title, setTitle] = useState("");
  const [days, setDays] = useState(30);
  const [incidentId, setIncidentId] = useState("");
  const [uploadId, setUploadId] = useState("");
  const needsDays = !["log_analysis", "incident_investigation"].includes(type);
  const incidents = useQuery({ queryKey: ["incidents", "report"], queryFn: () => api<Page<Incident>>("/incidents", { params: { page_size: 100 } }), enabled: type === "incident_investigation" });
  const uploads = useQuery({ queryKey: ["uploads", "report"], queryFn: () => api<Page<Upload>>("/logs/uploads", { params: { status: "completed", page_size: 100 } }), enabled: type === "log_analysis" });
  const generate = useMutation({
    mutationFn: () => api<ReportDetail>("/reports", { method: "POST", body: { report_type: type, title: title.trim() || null, days, incident_id: incidentId || null, upload_id: uploadId || null } }),
    onSuccess: (report) => { toast.show("Report generated."); void client.invalidateQueries({ queryKey: ["reports"] }); navigate(`/reports/${report.id}`); },
  });
  const blocked = (type === "incident_investigation" && !incidentId) || (type === "log_analysis" && !uploadId);
  return (
    <Card title="Generate a report" subtitle="Built only from stored workspace records.">
      <form className="space-y-3" onSubmit={(event) => { event.preventDefault(); generate.mutate(); }}>
        {generate.error && <Notice tone="crit">{errorMessage(generate.error)}</Notice>}
        <fieldset>
          <legend className="mb-1 text-xs font-medium text-ink-2">Report type</legend>
          <div className="space-y-1">
            {Object.entries(REPORT_LABEL).map(([value, label]) => (
              <label key={value} className={`flex cursor-pointer gap-2 rounded-md border p-2 ${type === value ? "border-primary/60 bg-primary/8" : "border-line-soft hover:border-line"}`}>
                <input type="radio" name="report-type" value={value} checked={type === value} onChange={() => setType(value)} className="mt-0.5 accent-[#3b82f6]" />
                <span><span className="block text-xs font-medium">{label}</span><span className="block text-2xs text-ink-3">{DESCRIPTIONS[value]}</span></span>
              </label>
            ))}
          </div>
        </fieldset>
        {needsDays && <Field label="Period">{(id) => <Select id={id} value={days} onChange={(e) => setDays(Number(e.target.value))}><option value={1}>Last 24 hours</option><option value={7}>Last 7 days</option><option value={30}>Last 30 days</option><option value={90}>Last 90 days</option></Select>}</Field>}
        {type === "incident_investigation" && <Field label="Incident">{(id) => <Select id={id} required value={incidentId} onChange={(e) => setIncidentId(e.target.value)}><option value="">Select an incident</option>{incidents.data?.items.map((i) => <option key={i.id} value={i.id}>{i.ref}: {i.title}</option>)}</Select>}</Field>}
        {type === "log_analysis" && <Field label="Analysed log file">{(id) => <Select id={id} required value={uploadId} onChange={(e) => setUploadId(e.target.value)}><option value="">Select a file</option>{uploads.data?.items.map((u) => <option key={u.id} value={u.id}>{u.filename}</option>)}</Select>}</Field>}
        <Field label="Title (optional)">{(id) => <Input id={id} maxLength={200} placeholder={`${REPORT_LABEL[type]} Report`} value={title} onChange={(e) => setTitle(e.target.value)} />}</Field>
        <Button type="submit" variant="primary" icon={FilePlus2} className="w-full" disabled={blocked} loading={generate.isPending}>Generate report</Button>
      </form>
    </Card>
  );
}

export default function Reports() {
  const { canWrite } = useAuth();
  const toast = useToast();
  const client = useQueryClient();
  const [search, setSearch] = useState("");
  const [type, setType] = useState("");
  const [page, setPage] = useState(1);
  const [removing, setRemoving] = useState<ReportSummary | null>(null);
  const query = useQuery({ queryKey: ["reports", search, type, page], queryFn: () => api<Page<ReportSummary>>("/reports", { params: { q: search, report_type: type, page, page_size: 15 } }), placeholderData: (previous) => previous });
  const remove = useMutation({
    mutationFn: (id: string) => api(`/reports/${id}`, { method: "DELETE" }),
    onSuccess: () => { toast.show("Report deleted."); setRemoving(null); void client.invalidateQueries({ queryKey: ["reports"] }); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  const linkClass = "inline-flex h-7 items-center gap-1 rounded-md border border-line bg-raised px-2 text-xs font-medium hover:bg-[#1b2a40]";
  return (
    <>
      <PageHeader description="Create reports for management or for the case file. Each one is a saved snapshot and can be exported as PDF or CSV." />
      <div className="grid items-start gap-3 xl:grid-cols-[340px_1fr]">
        {canWrite ? <Generator /> : <Card><Notice>Your role has read-only access, so you can view and download reports but not create them.</Notice></Card>}
        <Card title="Generated reports" bodyClass="" actions={<>
          <SearchInput className="w-48" value={search} onChange={(value) => { setSearch(value); setPage(1); }} placeholder="Search titles" />
          <Select aria-label="Report type" className="w-44" value={type} onChange={(e) => { setType(e.target.value); setPage(1); }}><option value="">All types</option>{Object.entries(REPORT_LABEL).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</Select>
        </>}>
          {query.isLoading ? <TableSkeleton /> : query.isError ? <ErrorState error={query.error} retry={() => void query.refetch()} /> : !query.data?.items.length ? (
            <EmptyState icon={FileChartColumn} title={search || type ? "No reports match" : "No reports yet"}>{search || type ? "Try a different search." : "Generate your first report using the form."}</EmptyState>
          ) : (
            <>
              <ul>
                {query.data.items.map((report) => (
                  <li key={report.id} className="flex flex-wrap items-center gap-x-3 gap-y-1.5 border-b border-line-soft px-4 py-2.5 last:border-0 hover:bg-raised/30">
                    <FileChartColumn size={15} className="text-ink-3" />
                    <Link to={`/reports/${report.id}`} className="min-w-0 flex-1 basis-56">
                      <span className="flex items-center gap-1.5 text-sm font-medium hover:text-cyan"><span className="truncate">{report.title}</span>{report.contains_demo && <DemoTag />}</span>
                      <span className="block truncate text-xs text-ink-3">{REPORT_LABEL[report.report_type]} · {formatFull(report.created_at)}{report.created_by && ` · ${report.created_by.full_name}`}</span>
                    </Link>
                    <a className={linkClass} href={downloadUrl(`/reports/${report.id}/pdf`)}><Download size={12} /> PDF</a>
                    <a className={linkClass} href={downloadUrl(`/reports/${report.id}/csv`)}><Download size={12} /> CSV</a>
                    {canWrite && <IconButton label={`Delete ${report.title}`} icon={Trash2} className="size-7" onClick={() => setRemoving(report)} />}
                  </li>
                ))}
              </ul>
              <Pagination page={page} pageSize={15} total={query.data.total} onChange={setPage} />
            </>
          )}
        </Card>
      </div>
      {removing && <ConfirmDialog title="Delete this report?" loading={remove.isPending} onCancel={() => setRemoving(null)} onConfirm={() => remove.mutate(removing.id)}>"{removing.title}" will be permanently removed. The underlying records are not affected.</ConfirmDialog>}
    </>
  );
}
