import { ArrowDown, ArrowUp, ChevronRight, ChevronsUpDown } from "lucide-react";
import { cn, formatDateTime } from "../lib/format";
import type { SecurityEvent } from "../lib/types";
import { DemoTag, Mono, SeverityBadge, StatusBadge } from "./ui";

export interface SortState { sort: string; order: "asc" | "desc" }

const COLUMNS: { key: string; label: string; sortable?: boolean; className?: string }[] = [
  { key: "ref", label: "Event ID", sortable: true },
  { key: "occurred_at", label: "Timestamp", sortable: true },
  { key: "event_type", label: "Event type", sortable: true },
  { key: "source_ip", label: "Source IP", sortable: true, className: "hidden md:table-cell" },
  { key: "destination_ip", label: "Destination IP", sortable: true, className: "hidden xl:table-cell" },
  { key: "severity", label: "Severity", sortable: true },
  { key: "status", label: "Status", sortable: true, className: "hidden sm:table-cell" },
];

export function EventsTable({ events, sort, onSort, onOpen, highlight, narrow }: { events: SecurityEvent[]; sort: SortState; onSort: (next: SortState) => void; onOpen: (id: string) => void; highlight?: Set<string>; narrow?: boolean }) {
  // Beside the live feed there is less room. The inspector still shows the destination address.
  const destination = narrow ? "hidden 2xl:table-cell" : "hidden xl:table-cell";
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[560px] text-left text-xs">
        <thead>
          <tr className="border-b border-line text-2xs tracking-wide text-ink-3 uppercase">
            {COLUMNS.map((column) => {
              const active = sort.sort === column.key;
              const Icon = active ? (sort.order === "asc" ? ArrowUp : ArrowDown) : ChevronsUpDown;
              return (
                <th key={column.key} scope="col" aria-sort={active ? (sort.order === "asc" ? "ascending" : "descending") : "none"} className={cn("px-3 py-2 font-medium first:pl-4", column.key === "destination_ip" ? destination : column.className)}>
                  <button type="button" onClick={() => onSort({ sort: column.key, order: active && sort.order === "desc" ? "asc" : "desc" })} className={cn("inline-flex items-center gap-1 uppercase hover:text-ink", active && "text-ink")}>
                    {column.label}<Icon size={11} className={active ? "" : "opacity-40"} />
                  </button>
                </th>
              );
            })}
            <th scope="col" className="px-3 py-2 pr-4 text-right font-medium">Action</th>
          </tr>
        </thead>
        <tbody>
          {events.map((event) => (
            <tr key={event.id} onClick={() => onOpen(event.id)} className={cn("cursor-pointer border-b border-line-soft transition-colors last:border-0 hover:bg-raised/60", highlight?.has(event.id) && "animate-arrive")}>
              <td className="py-1.5 pr-3 pl-4 whitespace-nowrap"><span className="inline-flex items-center gap-1.5"><Mono className="text-ink">{event.ref}</Mono>{event.is_demo && <DemoTag />}</span></td>
              <td className="tabular px-3 py-1.5 whitespace-nowrap text-ink-2">{formatDateTime(event.occurred_at)}</td>
              <td className="max-w-56 truncate px-3 py-1.5" title={event.description}><Mono className="text-ink-2">{event.event_type}</Mono></td>
              <td className="hidden px-3 py-1.5 whitespace-nowrap md:table-cell"><Mono>{event.source_ip ?? <span className="text-ink-3">n/a</span>}</Mono></td>
              <td className={cn("px-3 py-1.5 whitespace-nowrap", destination)}><Mono>{event.destination_ip ?? <span className="text-ink-3">n/a</span>}</Mono></td>
              <td className="px-3 py-1.5"><SeverityBadge short severity={event.severity} /></td>
              <td className="hidden px-3 py-1.5 sm:table-cell"><StatusBadge status={event.status} /></td>
              <td className="px-3 py-1 pr-4 text-right">
                <button type="button" onClick={(click) => { click.stopPropagation(); onOpen(event.id); }} className="inline-flex items-center gap-0.5 rounded px-1.5 py-0.5 text-xs font-medium text-cyan hover:bg-cyan/10" aria-label={`Investigate event ${event.ref}`}>
                  Investigate<ChevronRight size={12} />
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
