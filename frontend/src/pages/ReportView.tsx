import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, Download } from "lucide-react";
import type { ReactNode } from "react";
import { Link, useParams } from "react-router-dom";
import { SeverityBars } from "../components/charts";
import { Card, DemoTag, ErrorState, Mono, Notice, Skeleton, StatusBadge, SeverityBadge } from "../components/ui";
import { api, downloadUrl } from "../lib/api";
import { formatFull, REPORT_LABEL } from "../lib/format";
import type { ReportDetail } from "../lib/types";

const Section = ({ title, children }: { title: string; children: ReactNode }) => (
  <section className="border-t border-line-soft pt-4"><h3 className="mb-2 text-sm font-semibold">{title}</h3>{children}</section>
);
const Bullets = ({ items }: { items: string[] }) => <ul className="list-disc space-y-1 pl-4 text-sm leading-relaxed break-words text-ink-2 marker:text-ink-3">{items.map((item, index) => <li key={index}>{item}</li>)}</ul>;

export default function ReportView() {
  const { id = "" } = useParams();
  const query = useQuery({ queryKey: ["report", id], queryFn: () => api<ReportDetail>(`/reports/${id}`) });
  const back = <Link to="/reports" className="mb-3 inline-flex items-center gap-1 text-xs text-ink-2 hover:text-ink"><ArrowLeft size={13} /> Reports</Link>;
  if (query.isLoading) return <div className="space-y-3" role="status" aria-label="Loading">{back}<Skeleton className="h-96" /></div>;
  if (query.isError) return <>{back}<Card><ErrorState error={query.error} retry={() => void query.refetch()} /></Card></>;
  const report = query.data!;
  const { content } = report;
  const linkClass = "inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-raised px-3 text-sm font-medium hover:bg-[#1b2a40]";
  return (
    <div className="mx-auto max-w-4xl">
      {back}
      <Card>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <p className="text-xs text-ink-3">{content.workspace} · {REPORT_LABEL[report.report_type]}</p>
            <h2 className="mt-1 flex flex-wrap items-center gap-2 text-xl font-semibold tracking-tight">{content.title}{report.contains_demo && <DemoTag label="Demo data" />}</h2>
            <p className="mt-1 text-xs text-ink-3">Generated {formatFull(content.generated_at)}{report.created_by && ` by ${report.created_by.full_name}`}</p>
          </div>
          <div className="flex gap-2">
            <a className={linkClass} href={downloadUrl(`/reports/${id}/pdf`)}><Download size={14} /> PDF</a>
            <a className={linkClass} href={downloadUrl(`/reports/${id}/csv`)}><Download size={14} /> CSV</a>
          </div>
        </div>
        {report.contains_demo && <div className="mt-3"><Notice tone="warn">This report contains synthetic demonstration data. It does not describe real security activity.</Notice></div>}
        <div className="mt-4 space-y-4">
          <Section title="Executive summary"><p className="text-sm leading-relaxed text-ink">{content.executive_summary}</p></Section>
          <Section title="Severity breakdown"><div className="max-w-lg"><SeverityBars counts={content.severity_breakdown} /></div></Section>
          <Section title="Technical findings"><Bullets items={content.technical_findings} /></Section>
          {content.sections.filter((section) => section.items.length).map((section) => <Section key={section.title} title={section.title}><Bullets items={section.items} /></Section>)}
          <Section title="Recommendations"><Bullets items={content.recommendations} /></Section>
          <Section title={`Evidence (${content.evidence.length})`}>
            {content.evidence.length === 0 ? <p className="text-sm text-ink-3">No evidence records in this report.</p> : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[620px] text-left text-xs">
                  <thead><tr className="border-b border-line text-2xs tracking-wide text-ink-3 uppercase">{["Reference", "Severity", "Source", "Status", "Detail"].map((label) => <th key={label} scope="col" className="py-1.5 pr-3 font-medium">{label}</th>)}</tr></thead>
                  <tbody>
                    {content.evidence.map((row, index) => (
                      <tr key={index} className="border-b border-line-soft align-top last:border-0">
                        <td className="py-1.5 pr-3 whitespace-nowrap"><span className="inline-flex items-center gap-1"><Mono>{row.ref}</Mono>{row.demo && <DemoTag />}</span></td>
                        <td className="py-1.5 pr-3"><SeverityBadge severity={row.severity} /></td>
                        <td className="py-1.5 pr-3"><Mono>{row.source_ip ?? "n/a"}</Mono></td>
                        <td className="py-1.5 pr-3"><StatusBadge status={row.status} /></td>
                        <td className="py-1.5 break-all text-ink-2">{row.description}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>
          <Section title="Limitations"><Bullets items={content.limitations} /></Section>
        </div>
      </Card>
    </div>
  );
}
