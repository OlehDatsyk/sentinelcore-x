import { useQuery, useQueryClient } from "@tanstack/react-query";
import { FileSearch, FileUp, Loader2, UploadCloud, X } from "lucide-react";
import { useRef, useState, type DragEvent } from "react";
import { Link } from "react-router-dom";
import { Button, Card, DemoTag, EmptyState, ErrorState, Mono, Notice, PageHeader, Pagination, SearchInput, Select, StatusBadge, TableSkeleton, useToast } from "../components/ui";
import { api, errorMessage, uploadFile } from "../lib/api";
import { useAuth } from "../lib/auth";
import { cn, formatBytes, formatDateTime } from "../lib/format";
import type { Page, Upload } from "../lib/types";

const ALLOWED = [".log", ".txt", ".csv", ".json"];
export const MAX_MB = 25;

export function validateFile(file: File): string | null {
  const dot = file.name.lastIndexOf(".");
  const extension = dot >= 0 ? file.name.slice(dot).toLowerCase() : "";
  if (!ALLOWED.includes(extension)) return `${file.name}: unsupported type. Use ${ALLOWED.join(", ")}.`;
  if (file.size === 0) return `${file.name}: the file is empty.`;
  if (file.size > MAX_MB * 1024 * 1024) return `${file.name}: larger than the ${MAX_MB} MB limit.`;
  return null;
}

function Dropzone() {
  const { canWrite } = useAuth();
  const toast = useToast();
  const client = useQueryClient();
  const input = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const [progress, setProgress] = useState<{ name: string; percent: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const send = async (file: File) => {
    const problem = validateFile(file);
    if (problem) { setError(problem); return; }
    setError(null);
    setProgress({ name: file.name, percent: 0 });
    try {
      await uploadFile<Upload>("/logs/uploads", file, (percent) => setProgress({ name: file.name, percent }));
      toast.show(`${file.name} uploaded. Analysis has started.`);
      void client.invalidateQueries({ queryKey: ["uploads"] });
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setProgress(null);
      if (input.current) input.current.value = "";
    }
  };
  const onDrop = (event: DragEvent) => {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer.files[0];
    if (file && canWrite) void send(file);
  };
  return (
    <Card title="Upload a log file">
      <div onDragOver={(event) => { event.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)} onDrop={onDrop}
        className={cn("flex flex-col items-center rounded-md border border-dashed px-4 py-7 text-center transition-colors", dragging ? "border-cyan bg-cyan/5" : "border-line bg-[#0c1525]")}>
        {progress ? (
          <div className="w-full max-w-sm" role="status">
            <p className="mb-2 flex items-center justify-center gap-2 text-sm"><Loader2 size={14} className="animate-spin text-cyan" /> Uploading <span className="max-w-52 truncate font-medium">{progress.name}</span></p>
            <div className="h-1.5 rounded-full bg-raised" role="progressbar" aria-valuenow={progress.percent} aria-valuemin={0} aria-valuemax={100} aria-label="Upload progress"><div className="h-full rounded-full bg-cyan transition-all" style={{ width: `${progress.percent}%` }} /></div>
            <p className="tabular mt-1 text-xs text-ink-3">{progress.percent}%</p>
          </div>
        ) : (
          <>
            <UploadCloud size={24} className="text-ink-3" />
            <p className="mt-2 text-sm font-medium">Drag and drop a log file here</p>
            <p className="mt-0.5 text-xs text-ink-3">.log, .txt, .csv or .json, up to {MAX_MB} MB</p>
            <Button className="mt-3" icon={FileUp} disabled={!canWrite} onClick={() => input.current?.click()}>Choose file</Button>
            <input ref={input} data-testid="log-file-input" type="file" accept={ALLOWED.join(",")} aria-label="Choose log file" className="hidden" onChange={(event) => { const file = event.target.files?.[0]; if (file) void send(file); }} />
          </>
        )}
      </div>
      {error && <div className="mt-3"><Notice tone="crit" title="This file was not accepted" action={<button type="button" aria-label="Dismiss" onClick={() => setError(null)} className="text-ink-3 hover:text-ink"><X size={13} /></button>}>{error}</Notice></div>}
      <div className="mt-3 text-xs leading-relaxed text-ink-3">
        <p><span className="font-medium text-ink-2">Recognised formats:</span> syslog (RFC 3164 and 5424), Apache and Nginx access logs, CEF, firewall key=value lines, CSV with headers, JSON and NDJSON, Windows event exports and CloudTrail-style records.</p>
        <p className="mt-1.5">Files are only read as text and are never executed. The raw file is deleted once processing ends. Results and flagged lines are kept. Example files are in the repository's <Mono>sample_data</Mono> folder.</p>
      </div>
    </Card>
  );
}

export default function Logs() {
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("");
  const [page, setPage] = useState(1);
  const query = useQuery({
    queryKey: ["uploads", search, status, page],
    queryFn: () => api<Page<Upload>>("/logs/uploads", { params: { q: search, status, page, page_size: 12 } }),
    placeholderData: (previous) => previous,
    refetchInterval: (state) => state.state.data?.items.some((item) => item.status === "queued" || item.status === "processing") ? 1500 : false,
  });
  return (
    <>
      <PageHeader description="Upload security logs to parse, normalise and analyse them. Findings separate what the file shows from what it might mean." />
      <div className="grid items-start gap-3 xl:grid-cols-[380px_1fr]">
        <Dropzone />
        <Card title="Analysed files" bodyClass="" actions={<>
          <SearchInput className="w-48" value={search} onChange={(value) => { setSearch(value); setPage(1); }} placeholder="Search file name" />
          <Select aria-label="Status" className="w-32" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}><option value="">All statuses</option><option value="completed">Completed</option><option value="processing">Processing</option><option value="failed">Failed</option></Select>
        </>}>
          {query.isLoading ? <TableSkeleton /> : query.isError ? <ErrorState error={query.error} retry={() => void query.refetch()} /> : !query.data?.items.length ? (
            <EmptyState icon={FileSearch} title={search || status ? "No files match" : "No logs analysed yet"}>{search || status ? "Try a different search." : "Upload a file to see its findings, timeline and suspicious addresses."}</EmptyState>
          ) : (
            <>
              <ul>
                {query.data.items.map((upload) => (
                  <li key={upload.id} className="border-b border-line-soft last:border-0">
                    <Link to={`/logs/${upload.id}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 hover:bg-raised/40">
                      <FileSearch size={15} className="text-ink-3" />
                      <div className="min-w-0 flex-1 basis-48">
                        <p className="flex items-center gap-1.5 truncate text-sm font-medium">{upload.filename}{upload.is_demo && <DemoTag />}</p>
                        <p className="truncate text-xs text-ink-3">{formatBytes(upload.size_bytes)}{upload.detected_format && ` · ${upload.detected_format}`} · {formatDateTime(upload.created_at)}</p>
                        {upload.status === "failed" && upload.error_message && <p className="truncate text-xs text-[#fca5a5]" title={upload.error_message}>{upload.error_message}</p>}
                      </div>
                      {(upload.status === "queued" || upload.status === "processing") && <div className="h-1 w-24 rounded-full bg-raised" role="progressbar" aria-valuenow={upload.progress} aria-label="Processing progress"><div className="h-full rounded-full bg-warn transition-all" style={{ width: `${upload.progress}%` }} /></div>}
                      <StatusBadge status={upload.status} />
                    </Link>
                  </li>
                ))}
              </ul>
              <Pagination page={page} pageSize={12} total={query.data.total} onChange={setPage} />
            </>
          )}
        </Card>
      </div>
    </>
  );
}
